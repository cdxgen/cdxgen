import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { findPipBuildTarget } from "./pipRequirements.js";

const root = mkdtempSync(join(tmpdir(), "pip-requirements-poku-"));
process.on("exit", () => {
  try {
    rmSync(root, { recursive: true, force: true });
  } catch (_err) {
    // Ignore cleanup errors
  }
});

let counter = 0;
/**
 * Write a project with the given files and check its requirements.txt.
 */
const check = (content, files = {}) => {
  const dir = join(root, `case-${counter++}`);
  mkdirSync(dir, { recursive: true });
  for (const [name, text] of Object.entries(files)) {
    writeFileSync(join(dir, name), text);
  }
  const file = join(dir, "requirements.txt");
  writeFileSync(file, content);
  return findPipBuildTarget(file, [dir]);
};

describe("findPipBuildTarget() bypass spellings", () => {
  const refused = {
    "an editable install": "-e ./pkg\n",
    "a continuation inside the option": "-\\\ne ./pkg\n",
    "an abbreviated --editable": "--edit ./pkg\n",
    "a shorter abbreviated --editable": "--ed ./pkg\n",
    "an abbreviated --editable with an equals sign": "--editab=./pkg\n",
    "a joined -e": "-e./pkg\n",
    "an abbreviated include of an editable file": "--requirem inner.txt\n",
    "a joined -r include": "-rinner.txt\n",
    "a joined -c include": "-cinner.txt\n",
    "a quoted include": '-r "inner.txt"\n',
    "a single quoted include": "-r 'inner.txt'\n",
    "an abbreviated constraint": "--constr inner.txt\n",
    "a tab between option and value": "-e\t./pkg\n",
    "an abbreviated --no-binary": "--no-binar :all:\nsix\n",
    "--no-binary": "--no-binary=:all:\nsix\n",
    "--only-binary other than :all:": "--only-binary=:none:\nsix\n",
    "a remote include": "-r https://example.invalid/req.txt\n",
    "a remote constraint": "--constraint http://example.invalid/c.txt\n",
    "a file URL include": "-r file:///tmp/req.txt\n",
    "a missing include": "-r missing.txt\n",
    ".tbz": "pkg @ https://example.invalid/pkg-1.0.tbz\n",
    ".txz": "pkg @ https://example.invalid/pkg-1.0.txz\n",
    ".tlz": "pkg @ https://example.invalid/pkg-1.0.tlz\n",
    ".tar.lz": "pkg @ https://example.invalid/pkg-1.0.tar.lz\n",
    ".tar.lzma": "pkg @ https://example.invalid/pkg-1.0.tar.lzma\n",
    "an extensionless URL": "pkg @ https://example.invalid/download\n",
    "a bare extensionless URL": "https://example.invalid/download\n",
    "a direct reference without spaces":
      "pkg@https://example.invalid/pkg.tar.gz\n",
    "a URL whose marker separator is a semicolon without a space":
      "https://example.invalid/pkg.whl;pkg.tar.gz\n",
    "a version control URL": "git+https://example.invalid/pkg.git#egg=pkg\n",
    "a version control URL with a wheel name":
      "pkg @ git+https://example.invalid/pkg.whl\n",
    "a path that is not a wheel": "./pkg\n",
    "a path without a leading dot": "vendor/pkg\n",
    "a Windows path": "..\\pkg\n",
    "a Windows drive path": "C:\\pkg\n",
    "an absolute path": "/abs/pkg\n",
    "a home path": "~/pkg\n",
    "a directory path with extras": "./pkg[extra]\n",
    "an unset variable in a path": "$" + "{CDXGEN_POKU_UNSET_VARIABLE}/pkg\n",
    "an unknown option": "--bogus-option\nsix\n",
    "an ambiguous option prefix": "--no- ./x\n",
    "an unterminated quote": '-r "inner.txt\n',
    "a trailing backslash in quotes": '-r "inner.txt\\\n',
    "a missing option value": "-e\n",
    "an option with a value it does not take": "--pre=1\nsix\n",
    "a line separator inside a line": "six\u2028-e ./pkg\n",
    "a form feed inside a line": "six\f-e ./pkg\n",
    "a comment line that does not continue": "six \\\n# comment\n-e ./pkg\n",
    "an editable install after a hash that is not a comment":
      "six==1.0#x\n-e ./pkg\n",
  };
  for (const [name, content] of Object.entries(refused)) {
    it(`refuses ${name}`, () => {
      assert.ok(check(content, { "inner.txt": "-e ./pkg\n" }), content);
    });
  }

  it("expands a variable reference in a path with the name rule of pip", () => {
    process.env.CDXGEN_POKU_PIP_DIR = "vendor";
    try {
      assert.ok(check("$" + "{CDXGEN_POKU_PIP_DIR}/pkg\n"));
      // pip only expands upper case names, so a lower case name stays
      // literal and the line is still a path
      assert.ok(check("$" + "{cdxgen_poku_pip_dir}/pkg\n"));
      process.env.CDXGEN_POKU_PIP_INC = "inner.txt";
      assert.ok(
        check("-r $" + "{CDXGEN_POKU_PIP_INC}\n", { "inner.txt": "-e .\n" }),
      );
    } finally {
      delete process.env.CDXGEN_POKU_PIP_DIR;
      delete process.env.CDXGEN_POKU_PIP_INC;
    }
  });

  it("refuses an editable install in a UTF-16 file and in a file with another coding", () => {
    const dir = join(root, `case-${counter++}`);
    mkdirSync(dir, { recursive: true });
    const file = join(dir, "requirements.txt");
    writeFileSync(
      file,
      Buffer.concat([
        Buffer.from([0xff, 0xfe]),
        Buffer.from("-e ./pkg\n", "utf16le"),
      ]),
    );
    assert.ok(findPipBuildTarget(file, [dir]));
    writeFileSync(file, "# coding: utf-7\nsix\n");
    assert.ok(findPipBuildTarget(file, [dir]));
  });

  it("refuses latin-1, a coding comment past 1024 bytes and a UTF-32 mark", () => {
    const dir = join(root, `case-${counter++}`);
    mkdirSync(dir, { recursive: true });
    const file = join(dir, "requirements.txt");
    writeFileSync(
      file,
      Buffer.concat([
        Buffer.from("# -*- coding: latin-1 -*-\nsix", "latin1"),
        Buffer.from([0x85]),
        Buffer.from("-rinner.txt\n", "latin1"),
      ]),
    );
    assert.ok(findPipBuildTarget(file, [dir]));
    writeFileSync(file, `# ${"x".repeat(1100)}\n# coding: utf-16\nsix\n`);
    assert.ok(findPipBuildTarget(file, [dir]));
    writeFileSync(
      file,
      Buffer.concat([Buffer.from([0, 0, 0xfe, 0xff]), Buffer.from("six\n")]),
    );
    assert.ok(findPipBuildTarget(file, [dir]));
  });

  it("reads UTF-8 files with and without a coding comment or a BOM", () => {
    const dir = join(root, `case-${counter++}`);
    mkdirSync(dir, { recursive: true });
    const file = join(dir, "requirements.txt");
    for (const text of [
      "six\n",
      "# coding: utf-8\nsix\n",
      "# -*- coding: ascii -*-\nsix\n",
      "\ufeffsix\n",
    ]) {
      writeFileSync(file, text);
      assert.strictEqual(findPipBuildTarget(file, [dir]), undefined, text);
    }
  });

  it("refuses only an --only-binary value that lists :none:", () => {
    assert.ok(check("--only-binary=:none:\nsix\n"));
    assert.ok(check("--only-binary=numpy,:none:\nsix\n"));
    assert.strictEqual(check("--only-binary=numpy\nsix\n"), undefined);
    assert.strictEqual(check("--only-binary=:all:,numpy\nsix\n"), undefined);
  });

  it("refuses an existing source archive named without a path", () => {
    assert.ok(check("payload.tar.xz\n", { "payload.tar.xz": "" }));
    assert.ok(check("payload.tar.lzma\n", { "payload.tar.lzma": "" }));
  });

  it("refuses an include that is too deep or a project with too many includes", () => {
    const files = {};
    for (let index = 0; index < 8; index++) {
      files[`l${index}.txt`] = `-r l${index + 1}.txt\n`;
    }
    files["l8.txt"] = "six\n";
    assert.ok(check("-r l0.txt\n", files));
  });

  it("refuses a requirement that follows an include loop", () => {
    assert.ok(
      check("-r a.txt\n", {
        "a.txt": "-r requirements.txt\n-r b.txt\n",
        "b.txt": "-e .\n",
      }),
    );
  });
});

describe("findPipBuildTarget() includes outside the project", () => {
  it("refuses a relative include that leaves the project", () => {
    writeFileSync(join(root, "outside.txt"), "six\n");
    const found = check("-r ../outside.txt\n");
    assert.ok(found?.includes("include outside the project"), found);
  });

  it("refuses an absolute include", () => {
    const found = check(`-r ${join(root, "outside.txt")}\n`);
    assert.ok(found?.includes("include outside the project"), found);
  });

  it("refuses an include that is a link out of the project", () => {
    const dir = join(root, `case-${counter++}`);
    mkdirSync(dir, { recursive: true });
    try {
      symlinkSync(join(root, "outside.txt"), join(dir, "linked.txt"));
    } catch (_err) {
      // Creating links needs extra rights on some Windows runners.
      return;
    }
    const file = join(dir, "requirements.txt");
    writeFileSync(file, "-r linked.txt\n");
    const found = findPipBuildTarget(file, [dir]);
    assert.ok(found?.includes("include outside the project"), found);
  });

  it("reads an include inside the project", () => {
    assert.strictEqual(
      check("-r inner.txt\n", { "inner.txt": "six==1.16.0\n" }),
      undefined,
    );
  });
});

describe("findPipBuildTarget() ordinary requirements", () => {
  it("allows named requirements, specifiers, extras and markers", () => {
    const content = [
      "# comment",
      "requests==2.32.0",
      "flask[async]>=3 ; python_version >= '3.9'",
      "numpy>=1.20,<2",
      "zope.interface",
      "six  # trailing comment",
      "pkg ; sys_platform == 'linux'",
      "",
    ].join("\n");
    assert.strictEqual(check(content), undefined);
  });

  it("allows hashes, continuations and index options", () => {
    const content = [
      "requests==2.32.0 \\",
      "  --hash=sha256:abcd \\",
      "  --hash sha256:ef01",
      "--index-url https://example.com/simple",
      "-i https://example.com/simple",
      "--extra-index-url https://example.com/extra",
      "--extra-index https://example.com/extra",
      "--find-links https://example.com/wheels",
      "-f wheels",
      "--trusted-host example.com",
      "--no-index",
      "--prefer-binary",
      "--pre",
      "--require-hashes",
      "--only-binary=:all:",
      "--only-binary :all:",
      "",
    ].join("\n");
    assert.strictEqual(check(content), undefined);
  });

  it("allows wheel URLs, wheel paths and direct references to wheels", () => {
    const content = [
      "pkg @ https://example.com/pkg-1.0-py3-none-any.whl",
      "pkg[extra] @ https://example.com/pkg-1.0-py3-none-any.whl",
      "pkg @ https://example.com/pkg-1.0-py3-none-any.whl?token=1#sha256=ab",
      "https://example.com/other-1.0-py3-none-any.whl",
      "./wheels/third-1.0-py3-none-any.whl",
      "",
    ].join("\n");
    assert.strictEqual(check(content), undefined);
  });

  it("follows includes and constraints that only name packages", () => {
    assert.strictEqual(
      check("-r base.txt\n-c constraints.txt\n--requirement=base.txt\n", {
        "base.txt": "six==1.16.0\n",
        "constraints.txt": "six<2\n",
      }),
      undefined,
    );
  });

  it("expands a set variable that names an included file", () => {
    process.env.CDXGEN_POKU_PIP_INC2 = "base.txt";
    try {
      assert.strictEqual(
        check("-r $" + "{CDXGEN_POKU_PIP_INC2}\n", {
          "base.txt": "six==1.16.0\n",
        }),
        undefined,
      );
    } finally {
      delete process.env.CDXGEN_POKU_PIP_INC2;
    }
  });

  it("reads a file with a byte order mark and CRLF line ends", () => {
    assert.strictEqual(check("\ufeffsix==1.16.0\r\nrequests\r\n"), undefined);
  });

  it("keeps an option pip does not see after a tab with its requirement", () => {
    // pip separates options with a space only, so this is one URL, and not
    // the URL of a wheel.
    assert.ok(check("https://example.com/a.whl\t-f.zip\n"));
  });

  it("finds an editable install in a constraint file", () => {
    assert.ok(
      check("-c constraints.txt\n", { "constraints.txt": "pkg @ ./pkg\n" }),
    );
  });
});
