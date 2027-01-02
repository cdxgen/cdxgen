import { Buffer } from "node:buffer";
import {
  linkSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import {
  buildDotnetBundle as bundle,
  DATA_AT,
  buildDepsJson as depsJson,
  HOST_BYTES,
  int64,
  MARKER,
} from "../../test/helpers/dotnetBundleFixture.js";
import { isWin } from "../core/paths.js";
import { ui } from "../core/ui.js";
import {
  MAX_DEPS_JSON_BYTES,
  readBundledFile,
  readDotnetBundle,
} from "./dotnetBundle.js";
import { collectDotnetAppPackages } from "./dotnetRuntime.js";

function withRoot(fn) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-bundle-"));
  try {
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const SERILOG = depsJson({ "Serilog/4.0.0": ["Serilog.dll"] });
const APP_FILES = {
  "App.dll": "MZ",
  "App.runtimeconfig.json": "{}",
  "Serilog.dll": "MZ",
  "App.deps.json": SERILOG,
};

function put(root, file, content, mode = 0o644) {
  const absPath = join(root, file);
  mkdirSync(dirname(absPath), { recursive: true });
  writeFileSync(absPath, content, { mode });
  return absPath;
}

function read(content) {
  return withRoot((root) => readDotnetBundle(put(root, "App", content), root));
}

function debugMessages(fn) {
  const messages = [];
  const { debug } = ui.log;
  ui.log.debug = (message) => messages.push(message);
  try {
    fn();
  } finally {
    ui.log.debug = debug;
  }
  return messages;
}

const purlsOf = (root, owned) =>
  collectDotnetAppPackages(root, owned)
    .map((component) => component.purl)
    .sort();

describe("readDotnetBundle()", () => {
  it("reads each bundle version from each executable format", () => {
    for (const format of ["elf64", "elf32", "pe", "macho"]) {
      for (const major of [1, 2, 6]) {
        const found = read(bundle({ format, major, files: APP_FILES }));
        assert.deepStrictEqual(
          [found?.depsJson, found?.files.map(({ path }) => path)],
          [JSON.parse(SERILOG), Object.keys(APP_FILES)],
          `${format} ${major}`,
        );
      }
    }
  });

  it("picks the application's deps.json in a version 1 bundle", () => {
    const library = depsJson({ "Old/1.0.0": ["Old.dll"] });
    const files = {
      "A.Library.deps.json": library,
      "plugins/App.deps.json": library,
      ...APP_FILES,
    };
    assert.deepStrictEqual(
      read(bundle({ major: 1, files }))?.depsJson,
      JSON.parse(SERILOG),
    );
    // Without a runtimeconfig.json, two candidates cannot be told apart
    delete files["App.runtimeconfig.json"];
    assert.strictEqual(
      read(bundle({ major: 1, files })).problem,
      "the bundle names no deps.json",
    );
    delete files["A.Library.deps.json"];
    assert.deepStrictEqual(
      read(bundle({ major: 1, files }))?.depsJson,
      JSON.parse(SERILOG),
    );
  });

  it("reads lengths of two bytes, a byte order mark and a signed file", () => {
    const long = `${"a".repeat(300)}.dll`;
    const files = {
      [long]: "MZ",
      ...APP_FILES,
      "App.deps.json": `\uFEFF${SERILOG}`,
    };
    for (const major of [1, 6]) {
      const found = read(
        bundle({
          major,
          files,
          bundleId: "i".repeat(200),
          trailer: Buffer.alloc(5000, 0xfa),
        }),
      );
      assert.deepStrictEqual(found?.depsJson, JSON.parse(SERILOG));
      assert.strictEqual(found.files[0].path, long);
    }
  });

  it("finds a marker that crosses a read boundary", () => {
    const chunk = 1024 * 1024;
    for (const markerAt of [0, chunk - 40, chunk - 39, chunk - 8, chunk]) {
      const found = read(
        bundle({ files: APP_FILES, markerAt, dataBytes: chunk + 4096 }),
      );
      assert.ok(found, `marker at ${markerAt}`);
    }
  });

  it("passes markers that lead to no header", () => {
    // An earlier zero, an offset past the end, and one into the host itself
    const content = bundle({ files: APP_FILES, markerAt: 1000 });
    [0, 2 ** 40, 40].forEach((offset, i) => {
      int64(offset).copy(content, DATA_AT + 100 + i * 100);
      MARKER.copy(content, DATA_AT + 108 + i * 100);
    });
    assert.ok(read(content));
  });

  it("leaves out hosts without a bundle and markers outside the data", () => {
    assert.strictEqual(
      read(bundle({ files: APP_FILES, headerOffset: 0 })),
      undefined,
    );
    assert.strictEqual(
      read(bundle({ files: APP_FILES, format: "text" })),
      undefined,
    );
    // The marker as a constant of a file whose writable data ends before it
    const content = bundle({ files: APP_FILES });
    content.writeBigInt64LE(50n, 152);
    assert.strictEqual(read(content), undefined);
    assert.strictEqual(read(Buffer.from("MZ")), undefined);
    assert.strictEqual(read(Buffer.alloc(0)), undefined);
  });

  it("says why a malformed bundle has no deps.json", () => {
    const at = HOST_BYTES;
    const max = 2n ** 63n - 1n;
    const header = "the bundle header is not valid";
    const outside = "deps.json lies outside the file";
    const cases = [
      [{ headerOffset: -1 }, header],
      [{ headerOffset: max }, header],
      [{ count: 0 }, header],
      [{ count: -1 }, header],
      [{ bundleId: "" }, header],
      [{ major: 0 }, header],
      [{ location: { offset: -8, size: 10 } }, outside],
      [{ location: { offset: at, size: -1 } }, outside],
      [{ location: { offset: max, size: max } }, outside],
      [{ location: { offset: at, size: 100000 } }, outside],
      [{ location: { offset: 0, size: 0 } }, "the bundle names no deps.json"],
      [{ location: { offset: at, size: 1 } }, "deps.json is not valid JSON"],
      [
        { files: { ...APP_FILES, "App.deps.json": "null" } },
        "deps.json is not valid JSON",
      ],
    ];
    for (const [options, problem] of cases) {
      const found = read(bundle({ files: APP_FILES, ...options }));
      assert.deepStrictEqual(
        [found?.problem, found?.depsJson],
        [problem, undefined],
      );
    }
    // The count is only an upper bound for what the manifest holds
    assert.strictEqual(
      read(bundle({ files: APP_FILES, count: 2 ** 31 - 1 }))?.files.length,
      Object.keys(APP_FILES).length,
    );
    // A header that the end of the file cuts short
    const whole = bundle({ files: {}, count: 1 });
    for (const cut of [1, 30, 60]) {
      assert.strictEqual(
        read(whole.subarray(0, whole.length - cut))?.problem,
        header,
      );
    }
  });

  it("reads each byte once however many segments name it", () => {
    // Many writable segments over one marker, whose bundle is unreadable
    const content = bundle({ files: { ...APP_FILES, "App.deps.json": "{" } });
    const segments = 1168;
    const tableAt = content.length;
    const table = Buffer.alloc(segments * 56);
    for (let i = 0; i < segments; i++) {
      table.writeUInt32LE(1, i * 56);
      table.writeUInt32LE(6, i * 56 + 4);
      table.writeBigInt64LE(BigInt(DATA_AT + (i % 50)), i * 56 + 8);
      table.writeBigInt64LE(400n, i * 56 + 32);
    }
    content.writeBigInt64LE(BigInt(tableAt), 32);
    content.writeUInt16LE(segments, 56);
    const budget = { left: 0 };
    const found = withRoot((root) =>
      readDotnetBundle(
        put(root, "App", Buffer.concat([content, table])),
        root,
        budget,
      ),
    );
    assert.strictEqual(found.problem, "deps.json is not valid JSON");
    // The header, the table, the data, and the manifest up to the end
    assert.ok(
      -budget.left < 2 * (content.length + table.length),
      `${-budget.left} bytes read`,
    );
  });

  it("tries a bounded number of headers in each executable format", () => {
    for (const format of ["elf64", "elf32", "pe", "macho"]) {
      const content = bundle({ format, files: APP_FILES, markerAt: 2000 });
      const manifestBytes = 1000;
      const withMarkers = (count) => {
        const copy = Buffer.concat([content, Buffer.alloc(manifestBytes)]);
        for (let i = 0; i < count; i++) {
          int64(40 + i).copy(copy, DATA_AT + i * 40);
          MARKER.copy(copy, DATA_AT + 8 + i * 40);
        }
        return read(copy);
      };
      assert.ok(withMarkers(7).depsJson, format);
      assert.strictEqual(
        withMarkers(8).problem,
        "the bundle header is not valid",
        format,
      );
    }
  });

  it("does not read a deps.json over the size limit", () =>
    withRoot((root) => {
      const file = put(
        root,
        "App",
        bundle({
          files: APP_FILES,
          location: { offset: HOST_BYTES, size: MAX_DEPS_JSON_BYTES + 1 },
        }),
      );
      truncateSync(file, 4 * MAX_DEPS_JSON_BYTES);
      const budget = { left: 0 };
      assert.strictEqual(
        readDotnetBundle(file, root, budget).problem,
        "deps.json is too large",
      );
      assert.ok(budget.left < 0 && budget.left > -MAX_DEPS_JSON_BYTES);
    }));
});

describe("readBundledFile()", () => {
  it("returns a plain or a compressed file, and nothing that does not fit", () =>
    withRoot((root) => {
      const text = "MZ".repeat(5000);
      const files = { "a.dll": text, "b.dll": text };
      const file = put(
        root,
        "App",
        bundle({ files: { ...files, ...APP_FILES }, compressed: ["b.dll"] }),
      );
      const [plain, packed] = readDotnetBundle(file, root).files;
      const get = (entry, max = 10000) =>
        readBundledFile(file, root, entry, max)?.toString();
      assert.strictEqual(get(plain), text);
      assert.ok(packed.compressedSize > 0 && packed.compressedSize < 1000);
      assert.strictEqual(get(packed), text);
      for (const entry of [plain, packed]) {
        assert.strictEqual(get(entry, 9999), undefined);
        assert.strictEqual(get({ ...entry, offset: -1 }), undefined);
        assert.strictEqual(get({ ...entry, size: -1 }), undefined);
        assert.strictEqual(get({ ...entry, offset: 2 ** 40 }), undefined);
      }
      // A size that the compressed data exceeds or does not reach
      assert.strictEqual(get({ ...packed, size: 9999 }), undefined);
      assert.strictEqual(get({ ...packed, size: 10000 - 1 }), undefined);
      assert.strictEqual(get({ ...packed, size: 10001 }, 20000), undefined);
      assert.strictEqual(get({ ...plain, compressedSize: 10000 }), undefined);
    }));
});

describe("collectDotnetAppPackages() with single-file applications", () => {
  it("lists the packages and the runtime with the executable as location", () =>
    withRoot((root) => {
      const pack = "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.27";
      const content = bundle({
        files: {
          "App.deps.json": depsJson(
            {
              "App/1.0.0": ["App.dll"],
              [pack]: ["System.Runtime.dll"],
              "Serilog/4.0.0": ["Serilog.dll"],
              "System.Memory/4.5.0": [],
            },
            { "App/1.0.0": "project", [pack]: "runtimepack" },
          ),
        },
      });
      put(root, "app/My.Dotted.App", content);
      const found = collectDotnetAppPackages(root);
      assert.deepStrictEqual(
        found.map(({ type, purl }) => [type, purl]),
        [
          [
            "platform",
            "pkg:nuget/Microsoft.NETCore.App.Runtime.linux-x64@8.0.27",
          ],
          ["library", "pkg:nuget/Serilog@4.0.0"],
        ],
      );
      for (const component of found) {
        assert.deepStrictEqual(component.evidence.occurrences, [
          { location: "/app/My.Dotted.App" },
        ]);
      }
    }));

  it("skips owned, pack and linked files and keeps every copy", () =>
    withRoot((root) => {
      const content = bundle({ files: APP_FILES });
      const file = put(root, "opt/one/App", content);
      linkSync(file, join(root, "opt/one/Copy"));
      put(root, "owned/App", content);
      put(root, "usr/share/dotnet/packs/8.0.1/App", content);
      if (!isWin) {
        symlinkSync("one/App", join(root, "opt/App"));
      }
      const found = collectDotnetAppPackages(root, ["/owned/App"]);
      assert.strictEqual(found.length, 1);
      assert.deepStrictEqual(found[0].evidence.occurrences, [
        { location: "/opt/one/App" },
        { location: "/opt/one/Copy" },
      ]);
    }));

  it("keeps a folder application and a bundle of one directory apart", () =>
    withRoot((root) => {
      put(root, "app/App", bundle({ files: APP_FILES }));
      put(
        root,
        "app/Other.deps.json",
        depsJson({ "Serilog/3.0.0": ["Serilog.dll"] }),
      );
      put(root, "app/Other.runtimeconfig.json", "{}");
      put(root, "app/Serilog.dll", "MZ");
      assert.deepStrictEqual(purlsOf(root), [
        "pkg:nuget/Serilog@3.0.0",
        "pkg:nuget/Serilog@4.0.0",
      ]);
    }));

  it("leaves a class library's version out unless its file is a second copy", () =>
    withRoot((root) => {
      const files = {
        "App.deps.json": depsJson({
          "Serilog/4.0.0": ["Serilog.dll"],
          "Sqlite/2.1.6": ["libe_sqlite3.so"],
        }),
        "Serilog.dll": "MZ",
      };
      put(root, "app/App", bundle({ files }));
      // The SDK leaves native libraries beside the executable
      put(root, "app/libe_sqlite3.so", "");
      put(
        root,
        "app/A.Library.deps.json",
        depsJson({
          "Serilog/3.0.0": ["Serilog.dll"],
          "Sqlite/2.1.0": ["libe_sqlite3.so"],
          "Mono.Posix/5.20.1": ["Mono.Posix.dll"],
        }),
      );
      put(root, "app/Mono.Posix.dll", "MZ");
      const own = [
        "pkg:nuget/Mono.Posix@5.20.1",
        "pkg:nuget/Serilog@4.0.0",
        "pkg:nuget/Sqlite@2.1.6",
      ];
      assert.deepStrictEqual(purlsOf(root), own);
      put(root, "app/Serilog.dll", "MZ");
      assert.deepStrictEqual(
        purlsOf(root),
        [...own, "pkg:nuget/Serilog@3.0.0"].sort(),
      );
    }));
  it("stops at the byte budget and says so once", () =>
    withRoot((root) => {
      const content = bundle({ files: APP_FILES });
      for (const name of ["a", "b", "c", "d"]) {
        put(root, `app/${name}`, content);
      }
      const seen = [];
      const collect = (budget) =>
        collectDotnetAppPackages(root, [], {
          budget,
          onBundle: ({ file }) => seen.push(file),
        });
      const budget = { left: 2 ** 40 };
      const messages = debugMessages(() => collect(budget));
      assert.deepStrictEqual(messages, []);
      assert.deepStrictEqual(seen.splice(0), [
        "app/a",
        "app/b",
        "app/c",
        "app/d",
      ]);
      const perFile = (2 ** 40 - budget.left) / 4;
      assert.deepStrictEqual(
        debugMessages(() => collect({ left: 2 * perFile })),
        [
          "The NuGet packages of any single-file application from app/c on are not listed: too many bytes had to be read",
        ],
      );
      assert.deepStrictEqual(seen, ["app/a", "app/b"]);
    }));

  it("names a deps.json it cannot read in the debug log", () =>
    withRoot((root) => {
      const files = { ...APP_FILES, "App.deps.json": "{" };
      put(root, "app/App", bundle({ files }));
      put(root, "app/None", bundle({ files: { "None.dll": "MZ" } }));
      put(root, "app/Host", bundle({ headerOffset: 0 }));
      put(root, "app/Loose.deps.json", "{");
      put(root, "app/Whole.deps.json", SERILOG);
      put(root, "app/Serilog.dll", "MZ");
      const messages = debugMessages(() =>
        assert.strictEqual(collectDotnetAppPackages(root).length, 1),
      );
      assert.deepStrictEqual(messages, [
        "The NuGet packages of app/App are not listed: deps.json is not valid JSON",
        "The NuGet packages of app/None are not listed: the bundle names no deps.json",
        "The NuGet packages of app/Loose.deps.json are not listed: deps.json cannot be read or names no target",
      ]);
    }));
});
