import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { createBom, createRubyBom } from "../cli/index.js";
import { postProcess } from "../stages/postgen/postgen.js";

// A gemspec as `Gem::Specification#to_ruby` writes it on install
function installed(
  name,
  version,
  { runtime = {}, development = [], platform },
) {
  return [
    "# -*- encoding: utf-8 -*-",
    "Gem::Specification.new do |s|",
    `  s.name = "${name}".freeze`,
    `  s.version = "${version}".freeze`,
    ...(platform ? [`  s.platform = "${platform}".freeze`] : []),
    ...Object.entries(runtime).map(
      ([dep, requirement]) =>
        `  s.add_runtime_dependency(%q<${dep}>.freeze, ["${requirement}".freeze])`,
    ),
    ...development.map(
      (dep) =>
        `  s.add_development_dependency(%q<${dep}>.freeze, [">= 0".freeze])`,
    ),
    "end",
    "",
  ].join("\n");
}

function writeGem(home, name, version, spec = {}) {
  const fileName = [name, version, spec.platform].filter(Boolean).join("-");
  const file = join(
    home,
    "specifications",
    spec.isDefault ? "default" : "",
    `${fileName}.gemspec`,
  );
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, installed(name, version, spec));
}

// The gems of the lab in issue 5238
function writeLab(home) {
  writeGem(home, "lab-runtime", "1.0.0");
  writeGem(home, "lab-tool", "1.0.0");
  writeGem(home, "lab-client", "1.0.0", {
    runtime: { "lab-runtime": "= 1.0.0" },
    development: ["lab-tool"],
  });
}

async function scan(files, run) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-gem-links-"));
  try {
    files(root);
    return await run(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const options = () => ({
  projectType: ["ruby"],
  multiProject: true,
  installDeps: false,
  specVersion: 1.7,
});

async function dependsOn(files, run = (root) => createBom(root, options())) {
  const { bomJson } = await scan(files, run);
  const refs = new Set(bomJson.components.map((c) => c["bom-ref"]));
  refs.add(bomJson.metadata.component["bom-ref"]);
  const rows = Object.create(null);
  const dangling = [];
  for (const row of bomJson.dependencies || []) {
    dangling.push(
      ...[row.ref, ...(row.dependsOn || [])].filter((ref) => !refs.has(ref)),
    );
    rows[row.ref] = row.dependsOn;
  }
  assert.deepStrictEqual(dangling, []);
  return { rows, bomJson };
}

const CLIENT = "pkg:gem/lab-client@1.0.0";
const RUNTIME = "pkg:gem/lab-runtime@1.0.0";

describe("the dependency tree of installed gems", () => {
  it("links a runtime dependency and not a development one", async () => {
    const { rows } = await dependsOn((root) => writeLab(join(root, "gems")));
    assert.deepStrictEqual(rows[CLIENT], [RUNTIME]);
  });

  it("makes the root reach the dependency through the gem", async () => {
    const { rows, bomJson } = await dependsOn(
      (root) => writeLab(join(root, "ruby", "gems", "3.4.0")),
      async (root) => {
        const scanOptions = options();
        const bomNSData = await createBom(root, scanOptions);
        return postProcess(bomNSData, scanOptions, root);
      },
    );
    assert.deepStrictEqual(rows[CLIENT], [RUNTIME]);
    assert.deepStrictEqual(rows[bomJson.metadata.component["bom-ref"]], [
      CLIENT,
    ]);
  });

  it("links within one home, and only an unambiguous version", async () => {
    const { rows } = await dependsOn((root) => {
      const home = join(root, "a", "gems");
      writeGem(home, "app", "1.0", {
        runtime: {
          one: "~> 1.0",
          two: ">= 1",
          away: ">= 0",
          json: ">= 0",
          nat: ">= 0",
        },
      });
      writeGem(home, "one", "1.5");
      writeGem(home, "one", "2.0");
      writeGem(home, "two", "1.0");
      writeGem(home, "two", "2.0");
      writeGem(home, "json", "2.9.1", { isDefault: true });
      writeGem(home, "nat", "1.0", { platform: "x86_64-linux" });
      writeGem(join(root, "b", "gems"), "away", "1.0");
    });
    assert.deepStrictEqual(rows["pkg:gem/app@1.0"], [
      "pkg:gem/json@2.9.1",
      "pkg:gem/nat@1.0?platform=x86_64-linux",
      "pkg:gem/one@1.5",
    ]);
  });

  it("leaves the gems of a locked project as the lockfile links them", async () => {
    const lock = [
      "GEM",
      "  remote: https://rubygems.org/",
      "  specs:",
      "    lab-client (1.0.0)",
      "    lab-runtime (1.0.0)",
      "",
      "DEPENDENCIES",
      "  lab-client",
      "",
    ].join("\n");
    const { rows } = await dependsOn((root) => {
      writeFileSync(join(root, "Gemfile.lock"), lock);
      writeLab(join(root, "layer", "gems"));
      writeGem(join(root, "layer", "gems"), "other", "1.0", {
        runtime: { "lab-tool": ">= 0" },
      });
    });
    // The lockfile records no dependency, and none is added to it
    assert.deepStrictEqual(rows[CLIENT] || [], []);
    assert.strictEqual(rows["pkg:gem/other@1.0"], undefined);
  });

  it("links a gem home outside the locked project of a multi-project scan", async () => {
    const lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    z (1)\n";
    const { rows } = await dependsOn((root) => {
      mkdirSync(join(root, "app"));
      writeFileSync(join(root, "app", "Gemfile.lock"), lock);
      writeLab(join(root, "layer", "gems"));
    });
    assert.deepStrictEqual(rows[CLIENT], [RUNTIME]);
  });

  it("links the gems of a vendored bundle in an image", async () => {
    const { rows } = await dependsOn(
      (root) =>
        writeLab(join(root, "srv", "vendor", "bundle", "ruby", "3.4.0")),
      (root) => createRubyBom(root, { ...options(), projectType: ["oci"] }),
    );
    assert.deepStrictEqual(rows[CLIENT], [RUNTIME]);
  });
});
