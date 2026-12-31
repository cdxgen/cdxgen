// Scans of a Rust project whose fuzz crate is a workspace of its own, with a
// stand-in for cargo that writes the files cargo would write.

import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { postProcess } from "../stages/postgen/postgen.js";
import { validateBom } from "../validator/bomValidator.js";

const actualFs = await import("../core/fs.js");

const lockFile = (name, dependencies = []) =>
  [
    "version = 4",
    ...[name, ...dependencies].map(
      (entry) =>
        `\n[[package]]\nname = "${entry}"\nversion = "1.0.0"${
          entry === name && dependencies.length
            ? `\ndependencies = [\n${dependencies.map((d) => ` "${d}",\n`).join("")}]`
            : ""
        }`,
    ),
    "",
  ].join("\n");

const STALE_LOCK = lockFile("demo-fuzz", ["demo"]);
const CURRENT_LOCK = lockFile("demo-fuzz", ["demo", "added"]);

function writeTree(root, files) {
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), content);
  }
}

/** A safeSpawnSync under which cargo builds the two workspaces of `root`. */
const cargoStandIn = (root) => (_command, args) => {
  const manifest = args[args.indexOf("--manifest-path") + 1];
  const workspace = dirname(manifest || "");
  const isFuzz = workspace === join(root, "fuzz");
  const failed = { status: 101, stdout: "", stderr: "stand-in" };
  if (args[0] === "check") {
    const dep = (path) => `x.d: ${path}\n\n${path}:\n`;
    if (isFuzz) {
      writeTree(workspace, {
        "Cargo.lock": CURRENT_LOCK,
        "target/debug/deps/demo-1123456789abcdef.d": dep(
          join(root, "src", "lib.rs"),
        ),
        "target/debug/deps/demo_fuzz-2123456789abcdef.d": dep(
          join("src", "main.rs"),
        ),
      });
    } else {
      writeTree(workspace, {
        "Cargo.lock": lockFile("demo"),
        "target/debug/deps/demo-0123456789abcdef.d": dep(join("src", "lib.rs")),
      });
    }
    return { status: 0, stdout: "", stderr: "" };
  }
  if (args[0] !== "metadata") {
    return failed;
  }
  const names = isFuzz ? ["demo-fuzz", "demo"] : ["demo"];
  return {
    status: 0,
    stderr: "",
    stdout: JSON.stringify({
      workspace_root: workspace,
      target_directory: join(workspace, "target"),
      build_directory: join(workspace, "target"),
      workspace_members: [names[0]],
      packages: names.map((name) => ({
        id: name,
        name,
        version: "1.0.0",
        dependencies: [],
        targets: [{ name, kind: ["lib"] }],
      })),
      resolve: {
        root: names[0],
        nodes: names.map((id) => ({ id, deps: [], dependencies: [] })),
      },
    }),
  };
};

async function scan(options, check) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-rust-ws-")));
  try {
    writeTree(root, {
      "Cargo.toml": '[package]\nname = "demo"\nversion = "1.0.0"\n',
      "src/lib.rs": "",
      "fuzz/Cargo.toml":
        '[package]\nname = "demo-fuzz"\nversion = "1.0.0"\n\n[workspace]\n\n[dependencies]\ndemo = { path = ".." }\n',
      "fuzz/Cargo.lock": STALE_LOCK,
      "fuzz/src/main.rs": "",
    });
    const { createRustBom } = await esmock("./nativeBom.js", {
      "../core/fs.js": { ...actualFs, safeSpawnSync: cargoStandIn(root) },
    });
    const scanOptions = {
      deep: true,
      multiProject: true,
      projectType: ["rust"],
      specVersion: 1.6,
      ...options,
    };
    const bomNSData = await createRustBom(root, scanOptions);
    // Post-processing with introspection writes report files.
    const { bomJson } = await postProcess(
      bomNSData,
      { ...scanOptions, introspect: false },
      root,
    );
    check(root, bomJson);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

await describe("Rust project with a second workspace", async () => {
  await it("lists each source once, relative to the scanned directory", async () => {
    await scan({ installDeps: true }, (_root, bomJson) => {
      const sources = Object.fromEntries(
        bomJson.components
          .filter((component) => component.components)
          .map((component) => [
            component.name,
            component.components.map((file) =>
              file.properties[0].value.replaceAll("\\", "/"),
            ),
          ]),
      );
      assert.deepStrictEqual(sources, {
        demo: ["src/lib.rs"],
        "demo-fuzz": ["fuzz/src/main.rs"],
      });
      assert.ok(validateBom(bomJson));
    });
  });

  await it("reads the lock file cargo resolved and puts the project's own back", async () => {
    await scan(
      { installDeps: false, introspect: true },
      (root, { components }) => {
        assert.ok(components.some((component) => component.name === "added"));
        assert.strictEqual(
          readFileSync(join(root, "fuzz", "Cargo.lock"), "utf-8"),
          STALE_LOCK,
        );
        assert.ok(!existsSync(join(root, "Cargo.lock")));
      },
    );
  });

  await it("keeps a lock file it generated when dependencies may be installed", async () => {
    await scan({ installDeps: true }, (root) => {
      assert.strictEqual(
        readFileSync(join(root, "fuzz", "Cargo.lock"), "utf-8"),
        STALE_LOCK,
      );
      assert.ok(existsSync(join(root, "Cargo.lock")));
    });
  });
});
