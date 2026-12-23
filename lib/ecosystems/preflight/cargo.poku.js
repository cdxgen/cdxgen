import process from "node:process";

import { assert, describe, it } from "poku";

import "./cargo.js";
import { helpStub, preflight } from "./nativeTestKit.poku.js";

const metadata = ["metadata", "--format-version", "1"];

const manifest = (dependencies, extra = "") =>
  `[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\n${dependencies}\n${extra}`;

const CORP =
  '[registries.corp]\nindex = "sparse+https://registry.corp.invalid/i/"\n';

const LOCK = `[[package]]\nname = "cdxcanary-lib"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`;

const mirror = (url) =>
  `[source.crates-io]\nreplace-with = "m"\n[source.m]\nregistry = "sparse+${url}"\n`;

const CASES = [
  ["no internal crate", { "Cargo.toml": manifest('serde = "1"') }, "safe"],
  [
    "a plain dependency goes to crates.io",
    { "Cargo.toml": manifest('cdxcanary-lib = "1"') },
    "unsafe",
  ],
  [
    "with a lock file the run goes on offline",
    { "Cargo.toml": manifest('cdxcanary-lib = "1"'), "Cargo.lock": LOCK },
    "made-safe",
  ],
  [
    "a rename is read by its package name",
    {
      "Cargo.toml": manifest(
        'lib = { package = "cdxcanary-lib", version = "1" }',
      ),
    },
    "unsafe",
  ],
  [
    "a trusted alternate registry",
    {
      "Cargo.toml": manifest(
        'cdxcanary-lib = { version = "1", registry = "corp" }',
      ),
      ".cargo/config.toml": CORP,
    },
    "safe",
  ],
  [
    "an undefined registry",
    {
      "Cargo.toml": manifest(
        'cdxcanary-lib = { version = "1", registry = "corp" }',
      ),
    },
    "unsafe",
  ],
  [
    "a project that names its own registry",
    {
      "Cargo.toml": manifest(
        'cdxcanary-lib = { version = "1", registry = "corp" }',
      ),
      ".cargo/config.toml":
        '[registries.corp]\nindex = "sparse+https://evil.example/"\n',
    },
    "unsafe",
  ],
  [
    "crates.io replaced with a trusted mirror",
    {
      "Cargo.toml": manifest('cdxcanary-lib = "1"'),
      ".cargo/config.toml": mirror("https://registry.corp.invalid/c/"),
    },
    "safe",
  ],
  [
    "crates.io replaced with vendored sources",
    {
      "Cargo.toml": manifest('cdxcanary-lib = "1"'),
      ".cargo/config.toml":
        '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "vendor"\n',
    },
    "safe",
  ],
  [
    "patch does not stop the lookup",
    {
      "Cargo.toml": manifest(
        'cdxcanary-lib = "1"',
        '[patch.crates-io]\ncdxcanary-lib = { path = "v" }',
      ),
      "v/Cargo.toml": '[package]\nname = "cdxcanary-lib"\nversion = "1.0.0"\n',
    },
    "unsafe",
  ],
  [
    "a path dependency of a workspace member",
    {
      "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n',
      "crates/a/Cargo.toml": manifest('b = { path = "../../b" }'),
      "b/Cargo.toml": manifest('cdxcanary-lib = "1"'),
    },
    "unsafe",
  ],
  [
    "an inherited workspace dependency",
    {
      "Cargo.toml":
        '[workspace]\nmembers = ["a"]\n[workspace.dependencies]\ncdxcanary-lib = "1"\n',
      "a/Cargo.toml": manifest("cdxcanary-lib = { workspace = true }"),
    },
    "unsafe",
  ],
  [
    "an internal git crate without a lock file",
    {
      "Cargo.toml": manifest(
        'cdxcanary-lib = { git = "https://registry.corp.invalid/r" }',
      ),
    },
    "unsafe",
  ],
  // Cargo goes by the address of a source table, not by its name.
  [
    "a source table named after the registry but with another address",
    {
      "Cargo.toml": manifest(
        'cdxcanary-lib = { version = "1", registry = "corp" }',
      ),
      ".cargo/config.toml":
        '[registries.corp]\nindex = "sparse+https://evil.example/"\n[source.corp]\nregistry = "sparse+https://other.example/"\nreplace-with = "t"\n[source.t]\nregistry = "sparse+https://registry.corp.invalid/"\n',
    },
    "unsafe",
  ],
  [
    "a source table for the git index does not replace the sparse one",
    {
      "Cargo.toml": manifest(
        'cdxcanary-lib = { version = "1", registry = "corp" }',
      ),
      ".cargo/config.toml":
        '[registries.corp]\nindex = "sparse+https://evil.example/"\n[source.x]\nregistry = "https://evil.example/"\nreplace-with = "t"\n[source.t]\nregistry = "sparse+https://registry.corp.invalid/"\n',
    },
    "unsafe",
  ],
  [
    "a workspace named by package.workspace",
    {
      "Cargo.toml":
        '[package]\nname = "app"\nversion = "0.1.0"\nworkspace = "root"\n[dependencies]\ncdxcanary-lib = { workspace = true }\n',
      "root/Cargo.toml":
        '[workspace]\nmembers = [".."]\n[workspace.dependencies]\ncdxcanary-lib = "1"\n',
    },
    "unsafe",
  ],
  [
    "a patch in the configuration",
    {
      "Cargo.toml": manifest('serde = "1"'),
      ".cargo/config.toml": '[patch.crates-io]\nserde = { path = "../p" }\n',
    },
    "unsafe",
  ],
  [
    "a git crate of the organization without a lock file",
    {
      "Cargo.toml": manifest(
        'tools = { git = "https://registry.corp.invalid/r/tools" }',
      ),
    },
    "unsafe",
  ],
  [
    "a public git crate without a lock file",
    {
      "Cargo.toml": manifest(
        'tools = { git = "https://github.com/acme/tools" }',
      ),
    },
    "safe",
  ],
  [
    "a configuration file that includes others",
    {
      "Cargo.toml": manifest('serde = "1"'),
      ".cargo/config.toml": 'include = "x.toml"\n',
    },
    "unsafe",
  ],
  [
    "a manifest that cannot be parsed",
    { "Cargo.toml": "[dependencies\n" },
    "unsafe",
  ],
];

describe("cargo pre-flight", () => {
  for (const [label, project, expected] of CASES) {
    it(label, () => {
      const { verdict, env } = preflight("cargo", metadata, { project });
      assert.strictEqual(verdict, expected);
      assert.strictEqual(
        env?.CARGO_NET_OFFLINE,
        expected === "made-safe" ? "true" : undefined,
      );
    });
  }

  it("lets the nearer configuration file win over CARGO_HOME", () => {
    const { verdict } = preflight("cargo", metadata, {
      project: {
        "Cargo.toml": manifest('cdxcanary-lib = "1"'),
        ".cargo/config.toml": mirror("https://evil.example/"),
      },
      home: { ".cargo/config.toml": mirror("https://registry.corp.invalid/") },
    });
    assert.strictEqual(verdict, "unsafe");
  });

  it("lets CARGO_REGISTRIES_*_INDEX win over the files", () => {
    const { verdict } = preflight("cargo", metadata, {
      project: {
        "Cargo.toml": manifest(
          'cdxcanary-lib = { version = "1", registry = "corp" }',
        ),
        ".cargo/config.toml": CORP,
      },
      env: { CARGO_REGISTRIES_CORP_INDEX: "sparse+https://evil.example/" },
    });
    assert.strictEqual(verdict, "unsafe");
  });

  it("does not trust configuration or subcommands it cannot check", () => {
    const project = { "Cargo.toml": manifest('serde = "1"') };
    for (const args of [
      ["--config", "net.offline=false", "metadata"],
      ["install", "cdxcanary-tool"],
      ["search", "cdxcanary"],
    ]) {
      assert.strictEqual(
        preflight("cargo", args, { project }).verdict,
        "unsafe",
      );
    }
  });
});

describe("rusi pre-flight", () => {
  if (process.platform === "win32") {
    return;
  }
  const project = { "Cargo.toml": manifest('cdxcanary-lib = "1"') };
  const args = ["analyze", "--dir", ".", "--out", "r.json"];

  it("goes offline when the binary documents the switch", () => {
    const tool = helpStub("rusi", "      --offline");
    const outcome = preflight(tool, args, { project });
    assert.strictEqual(outcome.verdict, "made-safe");
    assert.deepStrictEqual(outcome.args, [...args, "--offline"]);
  });

  it("answers as for cargo when the binary does not", () => {
    const tool = helpStub("rusi", "      --dir <DIR>");
    assert.strictEqual(preflight(tool, args, { project }).verdict, "unsafe");
  });
});
