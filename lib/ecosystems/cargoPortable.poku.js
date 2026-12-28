import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { createRustBom } from "../cli/nativeBom.js";
import { collectCargoPortableRuntime } from "./cargoPortable.js";

const TARGET = "x86_64-unknown-linux-musl";
const sha256 = (data) => createHash("sha256").update(data).digest("hex");

function report(binary, { coverage = "linked-runtime-sections" } = {}) {
  const doc = {
    bomFormat: "CycloneDX",
    components: [
      {
        "bom-ref": "file-a",
        components: [
          {
            "bom-ref": "file-b",
            name: "/home/builder/secret/memcpy.o",
            properties: [
              { name: "cargo-portable:role", value: "libc" },
              { name: "cargo-portable:path", value: "/home/builder/secret" },
              { name: "cdx:cargo:hasNativeBuild", value: "true" },
            ],
            type: "file",
          },
        ],
        name: "self-contained/libc.a",
        type: "file",
      },
    ],
    metadata: {
      component: {
        hashes: [{ alg: "SHA-256", content: sha256(binary) }],
        name: "app",
        type: "file",
      },
      properties: [
        { name: "cargo-portable:coverage", value: coverage },
        { name: "cargo-portable:target_spec", value: TARGET },
        { name: "cargo-portable:gap", value: "/home/builder/secret unknown" },
      ],
    },
    specVersion: "1.6",
    version: 1,
  };
  doc.metadata.properties.push({
    name: "cargo-portable:report_sha256",
    value: sha256(JSON.stringify(doc)),
  });
  return doc;
}

function withProject(run) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-cargo-portable-"));
  const release = join(dir, "target", TARGET, "release");
  mkdirSync(release, { recursive: true });
  const add = (name, binary, doc) => {
    writeFileSync(join(release, name), binary);
    writeFileSync(
      join(release, `${name}.cdx.json`),
      `${JSON.stringify(doc)}\n`,
    );
  };
  const cleanup = () => rmSync(dir, { force: true, recursive: true });
  let result;
  try {
    result = run(dir, add);
  } finally {
    if (!result?.then) {
      cleanup();
    }
  }
  return result?.finally(cleanup);
}

const props = (component) =>
  Object.fromEntries(component.properties.map((p) => [p.name, p.value]));

describe("cargo-portable runtime reports", () => {
  it("nests the runtime files under the binary they are linked into", () => {
    withProject((dir, add) => {
      add("app", "binary", report("binary"));
      add("other", "second", report("second"));
      const [app, other] = collectCargoPortableRuntime(dir);
      assert.strictEqual(app.name, "app");
      assert.strictEqual(app.type, "file");
      assert.strictEqual(app.purl, undefined);
      assert.strictEqual(app.hashes[0].content, sha256("binary"));
      const appProps = props(app);
      assert.strictEqual(appProps["cargo-portable:target_spec"], TARGET);
      assert.strictEqual(appProps["cdx:cargo:runtimeInventoryGaps"], "1");
      assert.strictEqual(
        appProps["cdx:embeddedSbom:source"],
        `target/${TARGET}/release/app.cdx.json`,
      );
      assert.strictEqual(app.components[0].name, "self-contained/libc.a");
      const member = app.components[0].components[0];
      assert.strictEqual(member.name, "memcpy.o");
      assert.deepStrictEqual(props(member), { "cargo-portable:role": "libc" });
      assert.ok(!JSON.stringify(app.components).includes("/home/builder"));
      // The same runtime file in two binaries keeps two references.
      assert.notStrictEqual(
        app.components[0]["bom-ref"],
        other.components[0]["bom-ref"],
      );
    });
  });

  it("skips a report that does not match its binary", () => {
    withProject((dir, add) => {
      const edited = report("binary");
      edited.components[0].name = "renamed.a";
      add("edited", "binary", edited);
      add("stripped", "changed", report("binary"));
      add(
        "candidates",
        "binary",
        report("binary", { coverage: "runtime-candidates" }),
      );
      add("unrelated", "binary", { bomFormat: "CycloneDX", components: [] });
      add("broken", "binary", null);
      assert.deepStrictEqual(collectCargoPortableRuntime(dir), []);
    });
  });

  it("adds the binaries to a Rust BOM unless it is a pre-build one", async () => {
    await withProject(async (dir, add) => {
      writeFileSync(
        join(dir, "Cargo.toml"),
        '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n',
      );
      writeFileSync(
        join(dir, "Cargo.lock"),
        'version = 4\n\n[[package]]\nname = "app"\nversion = "1.0.0"\n',
      );
      add("app", "binary", report("binary"));
      const files = async (lifecycle) => {
        const { bomJson } = await createRustBom(dir, {
          installDeps: false,
          lifecycle,
          multiProject: true,
          specVersion: 1.7,
        });
        return bomJson.components.filter((c) => c.type === "file");
      };
      const [binary, ...rest] = await files(undefined);
      assert.strictEqual(rest.length, 0);
      assert.strictEqual(binary.components.length, 1);
      assert.deepStrictEqual(await files("pre-build"), []);
    });
  });
});
