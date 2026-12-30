import {
  closeSync,
  mkdtempSync,
  openSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync } from "node:zlib";

import { assert, describe, it } from "poku";

import {
  buildDotnetBundle,
  buildElf,
  buildElfWithOverlaps,
  buildFat,
  buildGoInfo,
  buildMachO,
  buildPe,
  buildUpxPacked,
} from "../../test/helpers/executableFixtures.js";
import { readAuditableCrates } from "./cargoAuditable.js";
import {
  componentsFromDepsJson,
  readBundledDepsJson,
} from "./dotnetRuntime.js";
import {
  executableFormat,
  readExecutableImages,
  readFileRange,
} from "./executableSections.js";
import { PRE_1_18_VERSION, readGoBuildModules } from "./goBuildInfo.js";
import { isUpxPacked } from "./upxHeader.js";

const work = mkdtempSync(join(tmpdir(), "cdxgen-sections-"));
process.on("exit", () => rmSync(work, { recursive: true, force: true }));

/** Write content to a file and hand the open file and its images to `read`. */
function withFile(content, read) {
  const path = join(work, "program");
  writeFileSync(path, content);
  const file = { fd: openSync(path, "r"), size: statSync(path).size };
  try {
    return read(file, readExecutableImages(file));
  } finally {
    closeSync(file.fd);
  }
}

const GO_INFO = buildGoInfo("go1.25.11 X:jsonv2", [
  ["path", "example.com/tool"],
  ["mod", "example.com/tool", "(devel)", ""],
  ["dep", "golang.org/x/crypto", "v0.39.0", "h1:abc="],
  ["dep", "example.com/old", "v1.0.0"],
  ["=>", "example.com/new", "v1.2.0", "h1:def="],
  ["dep", "example.com/local", "v0.0.0"],
  ["=>", "./local", "", ""],
  ["build", "GOOS", "linux"],
]);
const GO_PROGRAM = {
  goVersion: "go1.25.11 X:jsonv2",
  modules: [
    {
      path: "golang.org/x/crypto",
      version: "v0.39.0",
      sum: "h1:abc=",
      main: false,
    },
    { path: "example.com/new", version: "v1.2.0", sum: "h1:def=", main: false },
  ],
};

describe("readExecutableImages()", () => {
  const data = Buffer.from("content");
  for (const [format, content] of [
    ["elf", buildElf([{ name: ".one", data }])],
    ["macho", buildMachO([{ name: ".one", data }])],
    ["pe", buildPe([{ name: ".one", data }])],
  ]) {
    it(`finds a section of the ${format} format by name`, () => {
      withFile(content, (_file, images) => {
        assert.strictEqual(images.length, 1);
        assert.strictEqual(images[0].format, format);
        const section = images[0].sections.find((s) => s.name === ".one");
        assert.strictEqual(
          content
            .subarray(section.offset, section.offset + section.size)
            .toString(),
          "content",
        );
      });
    });

    it(`reads no section outside a ${format} file cut at any length`, () => {
      for (let length = 0; length < content.length; length++) {
        withFile(content.subarray(0, length), (file, images) => {
          for (const image of images) {
            for (const section of image.sections) {
              assert.ok(section.offset + section.size <= file.size);
            }
          }
        });
      }
    });

    it(`survives any single damaged byte in a ${format} header`, () => {
      for (let at = 0; at < content.length; at++) {
        const damaged = Buffer.from(content);
        damaged[at] = 0xff;
        withFile(damaged, (file, images) => {
          for (const section of images.flatMap((image) => image.sections)) {
            assert.ok(section.offset + section.size <= file.size);
          }
          readGoBuildModules(file, images);
          readAuditableCrates(file, images);
          readBundledDepsJson(file, images);
        });
      }
    });
  }

  it("reads every image of a fat Mach-O file", () => {
    const image = buildMachO([{ name: "__go_buildinfo", data: GO_INFO }]);
    withFile(buildFat([image, image]), (file, images) => {
      assert.strictEqual(images.length, 2);
      assert.deepStrictEqual(readGoBuildModules(file, images), [
        GO_PROGRAM,
        GO_PROGRAM,
      ]);
    });
  });

  it("does not take a Java class file for a fat Mach-O file", () => {
    assert.strictEqual(
      executableFormat(Buffer.from("cafebabe00000041", "hex")),
      undefined,
    );
  });
});

describe("readGoBuildModules()", () => {
  for (const [format, content] of [
    ["ELF", buildElf([{ name: ".go.buildinfo", data: GO_INFO }])],
    [
      "ELF without a section table",
      buildElf([{ name: ".x", data: GO_INFO }], { stripped: true }),
    ],
    ["Mach-O", buildMachO([{ name: "__go_buildinfo", data: GO_INFO }])],
    ["PE", buildPe([{ name: ".data", data: GO_INFO }])],
  ]) {
    it(`reads the toolchain and the compiled modules from ${format}`, () => {
      withFile(content, (file, images) => {
        assert.deepStrictEqual(readGoBuildModules(file, images), [GO_PROGRAM]);
      });
    });
  }

  it("does not claim to know the modules of a damaged or old program", () => {
    const old = Buffer.from(GO_INFO);
    old[15] = 0;
    withFile(
      buildElf([{ name: ".go.buildinfo", data: old }]),
      (file, images) => {
        assert.deepStrictEqual(readGoBuildModules(file, images), [
          { goVersion: PRE_1_18_VERSION, modules: undefined },
        ]);
      },
    );
    // The stated length of the module list runs past the end of the file.
    const long = Buffer.from(GO_INFO);
    const at = 32 + 1 + "go1.25.11 X:jsonv2".length;
    long[at + 1] = 0x7f;
    withFile(buildPe([{ name: ".data", data: long }]), (file, images) => {
      assert.strictEqual(
        readGoBuildModules(file, images)[0].modules,
        undefined,
      );
    });
  });
});

describe("readBundledDepsJson()", () => {
  const depsJson = {
    runtimeTarget: { name: ".NETCoreApp,Version=v10.0/osx-arm64" },
    targets: {
      ".NETCoreApp,Version=v10.0/osx-arm64": {
        "Newtonsoft.Json/13.0.3": {
          runtime: { "lib/Newtonsoft.Json.dll": {} },
        },
      },
    },
    libraries: {
      "runtimepack.Microsoft.NETCore.App.Runtime.osx-arm64/10.0.2": {
        type: "runtimepack",
      },
      "Newtonsoft.Json/13.0.3": { type: "package" },
    },
  };
  for (const major of [1, 2, 6]) {
    it(`reads the packages of a version ${major} bundle`, () => {
      withFile(buildDotnetBundle(depsJson, { major }), (file, images) => {
        assert.deepStrictEqual(
          componentsFromDepsJson(
            readBundledDepsJson(file, images),
            "bin/tool",
          ).map((component) => component.purl),
          [
            "pkg:nuget/Microsoft.NETCore.App.Runtime.osx-arm64@10.0.2",
            "pkg:nuget/Newtonsoft.Json@13.0.3",
          ],
        );
      });
    });
  }

  it("ignores a header position outside the file, and one of zero", () => {
    for (const headerOffset of [0n, -5n, 1n << 40n, (1n << 63n) - 1n]) {
      withFile(
        buildDotnetBundle(depsJson, { headerOffset }),
        (file, images) => {
          assert.strictEqual(readBundledDepsJson(file, images), undefined);
        },
      );
    }
  });
});

describe("readAuditableCrates()", () => {
  const read = (data) =>
    withFile(buildElf([{ name: ".dep-v0", data }]), readAuditableCrates);

  it("lists the crates that were compiled in, and where they came from", () => {
    assert.deepStrictEqual(
      read(
        deflateSync(
          JSON.stringify({
            packages: [
              { name: "tool", version: "1.0.0", source: "local", root: true },
              { name: "serde", version: "1.0.200", source: "crates.io" },
              {
                name: "cc",
                version: "1.0.0",
                source: "crates.io",
                kind: "build",
              },
              { name: 5, version: "1.0.0", source: "crates.io" },
              { name: "fork", version: "0.1.0", source: "git" },
              { name: "inner", version: "0.2.0", source: "registry" },
            ],
          }),
        ),
      ),
      [
        { name: "serde", version: "1.0.200", isPublic: true },
        { name: "fork", version: "0.1.0", isPublic: false },
        { name: "inner", version: "0.2.0", isPublic: false },
      ],
    );
  });

  it("gives up on a list that is no JSON or unpacks past the bound", () => {
    assert.deepStrictEqual(read(Buffer.from("not compressed")), []);
    assert.deepStrictEqual(read(deflateSync("{")), []);
    const crate = '{"name":"a","version":"1.0.0","source":"crates.io"}';
    assert.deepStrictEqual(
      read(
        deflateSync(`{"packages":[${crate}]${" ".repeat(33 * 1024 * 1024)}}`),
      ),
      [],
    );
  });
});

describe("hostile section tables", () => {
  const MB = 1024 * 1024;
  // Unbounded, each of these reads gigabytes and takes minutes.
  const readWithin = (content, read) => {
    const started = Date.now();
    const result = withFile(content, read);
    assert.ok(Date.now() - started < 5000);
    return result;
  };

  for (const [name, read] of [
    [".go.buildinfo", readGoBuildModules],
    [".data", readBundledDepsJson],
  ]) {
    it(`reads bytes that many ${name} sections share once`, () => {
      const file = buildElfWithOverlaps(name, 4000, Buffer.alloc(8 * MB));
      let bytesRead = 0;
      readWithin(file, (opened, images) => {
        opened.budget = { left: 64 * MB };
        read(opened, images);
        bytesRead = 64 * MB - opened.budget.left;
      });
      assert.ok(bytesRead > 0 && bytesRead < 10 * MB);
    });
  }

  it("stops at a number of places that only look like build information", () => {
    const magic = Buffer.from("\xff Go buildinf:", "latin1");
    const data = Buffer.concat([
      Buffer.alloc(magic.length * 5000, magic),
      GO_INFO,
    ]);
    readWithin(buildElf([{ name: ".go.buildinfo", data }]), (file, images) => {
      file.budget = { left: 64 * MB };
      assert.deepStrictEqual(readGoBuildModules(file, images), []);
      assert.ok(64 * MB - file.budget.left < 2 * MB);
    });
  });

  it("reads no more than the budget of a file", () => {
    withFile(Buffer.alloc(100), (file) => {
      file.budget = { left: 60 };
      assert.strictEqual(readFileRange(file, 0, 50).length, 50);
      assert.strictEqual(readFileRange(file, 0, 50), undefined);
    });
  });
});

describe("isUpxPacked()", () => {
  const isPacked = (content) =>
    withFile(content, (file) =>
      isUpxPacked(file, executableFormat(content.subarray(0, 8))),
    );

  it("recognises packed programs of each format", () => {
    for (const format of ["elf", "macho", "pe"]) {
      assert.ok(isPacked(buildUpxPacked(format)), format);
    }
    assert.ok(isPacked(buildUpxPacked("elf", { isBigEndian: true })));
  });

  it("does not match a program that only contains the text", () => {
    const text = Buffer.from("UPX!".repeat(200));
    for (const content of [
      buildElf([{ name: ".rodata", data: text }]),
      buildMachO([{ name: "__cstring", data: text }]),
      buildPe([{ name: ".rdata", data: text }]),
    ]) {
      assert.ok(!isPacked(content));
    }
  });

  it("does not match when a header is damaged or missing", () => {
    for (const format of ["elf", "pe"]) {
      const packed = buildUpxPacked(format);
      const at = packed.lastIndexOf("UPX!");
      const damaged = Buffer.from(packed);
      damaged[at + 9] ^= 1;
      assert.ok(!isPacked(damaged), format);
    }
    // The header behind the loader is gone, or describes another file.
    const packed = buildUpxPacked("elf");
    const first = packed.indexOf("UPX!");
    for (const position of [first, first + 6, first + 7, first + 12]) {
      const damaged = Buffer.from(packed);
      damaged[position] ^= 1;
      assert.ok(!isPacked(damaged));
    }
    // An unpacked program can hold a packed one as data.
    assert.ok(!isPacked(buildElf([{ name: ".data", data: packed }])));
    for (let length = 0; length < packed.length; length++) {
      assert.ok(!isPacked(packed.subarray(0, length)));
    }
  });
});
