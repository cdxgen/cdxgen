import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import { findLicenseId, getLicenses } from "../ecosystems/utils.js";
import {
  addLicenseText,
  isSpdxLicenseIdLike,
  readLicenseText,
} from "./spdx.js";

it("finds license id from name", () => {
  assert.deepStrictEqual(
    findLicenseId("Apache License Version 2.0"),
    "Apache-2.0",
  );
  assert.deepStrictEqual(
    findLicenseId("GNU General Public License (GPL) version 2.0"),
    "GPL-2.0-only",
  );
});

it("tells an SPDX license id from an expression, a name and a text", () => {
  for (const id of ["MIT", "0BSD", "GPL-2.0+", "Apache-2.0", "NOASSERTION"]) {
    assert.strictEqual(isSpdxLicenseIdLike(id), true, id);
  }
  // An id newer than the bundled list still has the form of one.
  assert.strictEqual(isSpdxLicenseIdLike("Future-License-9.0"), true);
  for (const value of [
    "",
    undefined,
    null,
    ["MIT"],
    "MIT OR Apache-2.0",
    "(MIT)",
    "MIT License",
    "MIT\n",
    "+MIT",
    "https://opensource.org/licenses/MIT",
    "x/../../LICENSE",
    `MIT${"-x".repeat(100)}`,
  ]) {
    assert.strictEqual(isSpdxLicenseIdLike(value), false, String(value));
  }
});

/*
it("get repo license", async () => {
  let license = await getRepoLicense(
    "https://github.com/ShiftLeftSecurity/sast-scan",
    {
      group: "ShiftLeftSecurity",
      name: "sast-scan",
    },
  );
  assert.deepStrictEqual(license, {
    id: "Apache-2.0",
    url: "https://github.com/ShiftLeftSecurity/sast-scan/blob/master/LICENSE",
  });

  license = await getRepoLicense("https://github.com/cdxgen/cdxgen", {
    group: "cyclonedx",
    name: "cdxgen",
  });
  assert.deepStrictEqual(license, {
    id: "Apache-2.0",
    url: "https://github.com/cdxgen/cdxgen/blob/master/LICENSE",
  });

  license = await getRepoLicense("https://cloud.google.com/go", {
    group: "cloud.google.com",
    name: "go"
  });
  assert.deepStrictEqual(license, "Apache-2.0");

  license = await getRepoLicense(undefined, {
    group: "github.com/ugorji",
    name: "go"
  });
  assert.deepStrictEqual(license, {
    id: "MIT",
    url: "https://github.com/ugorji/go/blob/master/LICENSE"
  });
});

it("get go pkg license", async () => {
  let license = await getGoPkgLicense({
    group: "github.com/Azure/azure-amqp-common-go",
    name: "v2",
  });
  assert.deepStrictEqual(license, [
    {
      id: "MIT",
      url: "https://pkg.go.dev/github.com/Azure/azure-amqp-common-go/v2?tab=licenses",
    },
  ]);

  license = await getGoPkgLicense({
    group: "go.opencensus.io",
    name: "go.opencensus.io",
  });
  assert.deepStrictEqual(license, [
    {
      id: "Apache-2.0",
      url: "https://pkg.go.dev/go.opencensus.io?tab=licenses",
    },
  ]);

  license = await getGoPkgLicense({
    group: "github.com/DataDog",
    name: "zstd",
  });
  assert.deepStrictEqual(license, [
    {
      id: "BSD-3-Clause",
      url: "https://pkg.go.dev/github.com/DataDog/zstd?tab=licenses",
    },
  ]);
});
*/

it("get licenses", () => {
  let licenses = getLicenses({ license: "MIT" });
  assert.deepStrictEqual(licenses, [
    {
      license: {
        id: "MIT",
        url: "https://opensource.org/licenses/MIT",
      },
    },
  ]);

  licenses = getLicenses({ license: ["MIT", "GPL-3.0-or-later"] });
  assert.deepStrictEqual(licenses, [
    {
      license: {
        id: "MIT",
        url: "https://opensource.org/licenses/MIT",
      },
    },
    {
      license: {
        id: "GPL-3.0-or-later",
        url: "https://opensource.org/licenses/GPL-3.0-or-later",
      },
    },
  ]);

  licenses = getLicenses({
    license: {
      id: "MIT",
      url: "https://opensource.org/licenses/MIT",
    },
  });
  assert.deepStrictEqual(licenses, [
    {
      license: {
        id: "MIT",
        url: "https://opensource.org/licenses/MIT",
      },
    },
  ]);

  licenses = getLicenses({
    license: [
      {
        type: "MIT",
        url: "https://github.com/harvesthq/chosen/blob/master/LICENSE.md",
      },
    ],
  });
  assert.deepStrictEqual(licenses, [
    {
      license: {
        id: "MIT",
        url: "https://github.com/harvesthq/chosen/blob/master/LICENSE.md",
      },
    },
  ]);

  licenses = getLicenses({
    license: "GPL-2.0+",
  });
  assert.deepStrictEqual(licenses, [
    {
      license: {
        id: "GPL-2.0-or-later",
        url: "https://opensource.org/licenses/GPL-2.0-or-later",
      },
    },
  ]);

  licenses = getLicenses({
    license: "(MIT or Apache-2.0)",
  });
  assert.deepStrictEqual(licenses, [
    {
      expression: "MIT OR Apache-2.0",
    },
  ]);

  // In case this is not a known license in the current build but it is a valid SPDX license expression
  licenses = getLicenses({
    license: "NOT-GPL-2.1+",
  });
  assert.deepStrictEqual(licenses, [
    {
      expression: "NOT-GPL-2.1+",
    },
  ]);

  licenses = getLicenses({
    license: "GPL-3.0-only WITH Classpath-exception-2.0",
  });
  assert.deepStrictEqual(licenses, [
    {
      expression: "GPL-3.0-only WITH Classpath-exception-2.0",
    },
  ]);

  // New cases for license enhancement
  assert.deepStrictEqual(getLicenses({ license: "Apache 2.0" }), [
    {
      license: {
        id: "Apache-2.0",
        url: "https://opensource.org/licenses/Apache-2.0",
      },
    },
  ]);

  assert.deepStrictEqual(getLicenses({ license: "GPL-3.0" }), [
    {
      license: {
        id: "GPL-3.0-only",
        url: "https://opensource.org/licenses/GPL-3.0-only",
      },
    },
  ]);

  assert.deepStrictEqual(getLicenses({ license: "BSD New" }), [
    {
      license: {
        id: "BSD-3-Clause",
        url: "https://opensource.org/licenses/BSD-3-Clause",
      },
    },
  ]);

  licenses = getLicenses({
    license: undefined,
  });
  assert.deepStrictEqual(licenses, undefined);

  // Issue 4466: resolveNpmLicense turns the legacy npm `licenses` field into a
  // `license` value; each shape it produces converts to CycloneDX licenses.
  licenses = getLicenses({
    license: {
      type: "MIT",
      url: "https://github.com/mattyork/fuzzy/blob/master/LICENSE-MIT",
    },
  });
  assert.deepStrictEqual(licenses, [
    {
      license: {
        id: "MIT",
        url: "https://opensource.org/licenses/MIT",
      },
    },
  ]);
  licenses = getLicenses({ license: "MIT OR Apache-2.0" });
  assert.deepStrictEqual(licenses, [{ expression: "MIT OR Apache-2.0" }]);
  // `licenses` on a package is the CycloneDX list in cdxgen's model, never
  // manifest data, so it is not read as a license declaration.
  assert.deepStrictEqual(
    getLicenses({ licenses: [{ type: "MIT" }, "Apache-2.0"] }),
    undefined,
  );
});

it("joins a list of ids into one OR expression when the ecosystem documents the list as a choice", () => {
  // The Maven model reference: the user can select any of them, not that
  // they must accept all.
  assert.deepStrictEqual(
    getLicenses({ license: ["EPL-1.0", "LGPL-2.1-only"] }, "maven"),
    [{ expression: "EPL-1.0 OR LGPL-2.1-only" }],
  );
  // Composer: an array names a disjunctive license.
  assert.deepStrictEqual(
    getLicenses({ license: ["MIT", "Apache-2.0", "MIT"] }, "composer"),
    [{ expression: "MIT OR Apache-2.0" }],
  );
  // npm: the deprecated licenses array means the same.
  assert.deepStrictEqual(
    getLicenses({ license: ["MIT", "Apache-2.0"] }, "npm"),
    [{ expression: "MIT OR Apache-2.0" }],
  );
  // Without an ecosystem the entries stay separate, so the meaning of one
  // ecosystem's manifest never reaches another.
  assert.deepStrictEqual(
    getLicenses({ license: ["EPL-1.0", "LGPL-2.1-only"] }),
    [
      {
        license: {
          id: "EPL-1.0",
          url: "https://opensource.org/licenses/EPL-1.0",
        },
      },
      {
        license: {
          id: "LGPL-2.1-only",
          url: "https://opensource.org/licenses/LGPL-2.1-only",
        },
      },
    ],
  );
  // RubyGems leaves how the licenses combine undefined, so a gem keeps one
  // entry per license.
  assert.deepStrictEqual(
    getLicenses({ license: ["BSD-2-Clause", "Ruby"] }, "gem"),
    [
      {
        license: {
          id: "BSD-2-Clause",
          url: "https://opensource.org/licenses/BSD-2-Clause",
        },
      },
      { license: { id: "Ruby", url: "https://opensource.org/licenses/Ruby" } },
    ],
  );
  // A mixed list or a list with a free-text name has no known meaning.
  assert.deepStrictEqual(
    getLicenses({ license: ["MIT", "Acme Commercial EULA"] }, "maven"),
    [
      { license: { id: "MIT", url: "https://opensource.org/licenses/MIT" } },
      { license: { name: "Acme Commercial EULA" } },
    ],
  );
  assert.deepStrictEqual(
    getLicenses({ license: ["MIT", "https://acme.example/LICENSE"] }, "maven"),
    [
      { license: { id: "MIT", url: "https://opensource.org/licenses/MIT" } },
      { license: { name: "CUSTOM", url: "https://acme.example/LICENSE" } },
    ],
  );
  // One distinct id is no choice; the duplicate keeps its entry as before.
  assert.deepStrictEqual(getLicenses({ license: ["MIT", "MIT"] }, "maven"), [
    { license: { id: "MIT", url: "https://opensource.org/licenses/MIT" } },
    { license: { id: "MIT", url: "https://opensource.org/licenses/MIT" } },
  ]);
});

it("identifies a license by its own title, not the licenses its text quotes", async () => {
  const { guessLicenseId, licenseIdFromText } = await import("./spdx.js");
  const gpl3 = [
    "                    GNU GENERAL PUBLIC LICENSE",
    "                       Version 3, 29 June 2007",
    "",
    " Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>",
    "  ... This General Public License does not permit incorporating your",
    "program into proprietary programs.  ... consider it more useful to permit",
    "linking proprietary applications with the library.  If this is what you",
    "want to do, use the GNU Lesser General Public License instead of this",
    "License.",
  ].join("\n");
  assert.strictEqual(guessLicenseId(gpl3), "GPL-3.0-only");
  const cases = {
    "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991": "GPL-2.0-only",
    "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999":
      "LGPL-2.1-only",
    "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007":
      "LGPL-3.0-only",
    "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007":
      "AGPL-3.0-only",
    "The LLVM Project is under the Apache License v2.0 with LLVM Exceptions:\n\n Apache License\n Version 2.0, January 2004\n ---- LLVM Exceptions to the Apache 2.0 License ----":
      "Apache-2.0 WITH LLVM-exception",
    "                                 Apache License\n                           Version 2.0, January 2004":
      "Apache-2.0",
    "MIT License\n\nCopyright (c) 2026 Someone\n\nPermission is hereby granted, free of charge, to any person":
      "MIT",
    "Boost Software License - Version 1.0 - August 17th, 2003": "BSL-1.0",
    "Mozilla Public License Version 2.0\n==================================":
      "MPL-2.0",
    "Copyright (c) 2026 X\n\nRedistribution and use in source and binary forms, with or without modification, are permitted ... Neither the name of the copyright holder nor":
      "BSD-3-Clause",
    "Copyright (c) 2026 X\n\nRedistribution and use in source and binary forms, with or without modification, are permitted provided":
      "BSD-2-Clause",
    "This software is provided 'as-is', without any express or implied warranty. ... Permission is granted to anyone to use this software for any purpose":
      "Zlib",
  };
  for (const [text, id] of Object.entries(cases)) {
    assert.strictEqual(licenseIdFromText(text), id, text.slice(0, 40));
  }
  assert.strictEqual(licenseIdFromText("Some custom terms"), undefined);
  assert.strictEqual(licenseIdFromText(""), undefined);
});

it("reads a license text only from the package's own directory", () => {
  const previousCwd = process.cwd();
  const work = mkdtempSync(join(tmpdir(), "cdxgen-license-text-"));
  try {
    // A stray `undefined/LICENSE` in the working directory must not be
    // taken for the license of every package that has no directory.
    mkdirSync(join(work, "undefined"));
    writeFileSync(join(work, "undefined", "LICENSE"), "not yours");
    process.chdir(work);
    for (const pkg of [{}, { realPath: undefined }, { realPath: "" }]) {
      const licenseContent = { name: "Proprietary" };
      addLicenseText(pkg, "Proprietary", licenseContent);
      assert.strictEqual(licenseContent.text, undefined);
    }
    const pkgDir = join(work, "pkg");
    mkdirSync(pkgDir);
    writeFileSync(join(pkgDir, "LICENSE.md"), "# Proprietary terms");
    const licenseContent = { name: "Proprietary" };
    addLicenseText({ realPath: pkgDir }, "Proprietary", licenseContent);
    assert.deepStrictEqual(licenseContent.text, {
      content: "# Proprietary terms",
      contentType: "text/markdown",
    });
    // Oversized files and anything that is not a regular file are skipped.
    writeFileSync(join(pkgDir, "NOTICE"), "x".repeat(1024 * 1024 + 1));
    assert.strictEqual(
      readLicenseText(join(pkgDir, "NOTICE"), "text/plain"),
      null,
    );
    assert.strictEqual(readLicenseText(pkgDir, "text/plain"), null);
    assert.strictEqual(
      readLicenseText(join(pkgDir, "missing"), "text/plain"),
      null,
    );
  } finally {
    process.chdir(previousCwd);
    rmSync(work, { recursive: true, force: true });
  }
});

it("guesses a license from a name its text mentions, in any case and across lines", async () => {
  const { guessLicenseId } = await import("./spdx.js");
  assert.strictEqual(
    guessLicenseId(
      "Copyright (c) 2026 Someone\n\nMade available under the terms of the\neclipse public license v1.0.",
    ),
    "EPL-1.0",
  );
  assert.strictEqual(
    guessLicenseId("Released under the Eclipse Public\nLicense v2.0."),
    "EPL-2.0",
  );
  assert.strictEqual(guessLicenseId("Some custom terms"), undefined);
  assert.strictEqual(findLicenseId("apache-2.0"), "Apache-2.0");
});
