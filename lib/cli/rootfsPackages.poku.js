// What a scan of a root file system reports for packages that several parts of
// cdxgen have to agree on. The scan runs in a child process without plugins.

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import { zipOf } from "../../test/helpers/zipFixture.js";

// The script is outside the project, where Deno does not find its import map.
const DENO_ARGS = globalThis.Deno
  ? ["run", "-A", "--config", resolve("deno.json")]
  : [];
const INDEX = pathToFileURL(resolve("lib/cli/index.js")).href;

function scanRootfs(files) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-rootfs-packages-"));
  try {
    const root = join(dir, "root");
    for (const [file, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    }
    const script = join(dir, "scan.mjs");
    writeFileSync(
      script,
      `import { createBom } from ${JSON.stringify(INDEX)};
const bom = await createBom(${JSON.stringify(root)}, ${JSON.stringify({
        projectType: ["rootfs"],
        multiProject: true,
        installDeps: false,
        specVersion: 1.7,
      })});
console.log("@@" + JSON.stringify(bom.bomJson));
`,
    );
    const result = spawnSync(process.execPath, [...DENO_ARGS, script], {
      cwd: process.cwd(),
      encoding: "utf-8",
      env: { ...process.env, CDXGEN_PLUGINS_DIR: join(dir, "no-plugins") },
      maxBuffer: 64 * 1024 * 1024,
    });
    const line = result.stdout.split("\n").find((l) => l.startsWith("@@"));
    if (!line) {
      throw new Error(result.stderr || result.stdout);
    }
    return JSON.parse(line.slice(2));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const gemspec = (name, version, dependency) => `Gem::Specification.new do |s|
  s.name = "${name}".freeze
  s.version = "${version}"
  ${dependency ? `s.add_runtime_dependency(%q<${dependency}>.freeze, [">= 1".freeze])` : ""}
end
`;

describe("packages of a root file system", () => {
  const bom = scanRootfs({
    "etc/os-release": "ID=alpine\nVERSION_ID=3.22.0\n",
    "usr/lib/dotnet/templates/10.0.1/acme.templates.10.0.1.nupkg": zipOf({
      "Acme.Templates.nuspec": `<?xml version="1.0"?>
<package><metadata><id>Acme.Templates</id><version>10.0.1</version></metadata></package>`,
    }),
    "app/bundle/specifications/serverengine-2.4.0.gemspec": gemspec(
      "serverengine",
      "2.4.0",
      "logger",
    ),
    "usr/lib/ruby/gems/3.4.0/specifications/default/logger-1.6.4.gemspec":
      gemspec("logger", "1.6.4"),
    "usr/share/php/.registry/xml_util.reg":
      'a:3:{s:4:"name";s:8:"XML_Util";s:7:"version";a:1:{s:7:"release";s:5:"1.4.5";}s:7:"license";s:12:"BSD-3-Clause";}',
  });
  const refs = bom.components.map((component) => component["bom-ref"]);
  const dependsOn = (ref) =>
    bom.dependencies.find((row) => row.ref === ref)?.dependsOn;

  it("does not take a scanned directory for a package", () => {
    assert.ok(refs.includes("pkg:nuget/Acme.Templates@10.0.1"));
    assert.deepStrictEqual(
      refs.filter((ref) => ref.startsWith("pkg:nuget/")),
      ["pkg:nuget/Acme.Templates@10.0.1"],
    );
    const known = new Set([...refs, bom.metadata.component["bom-ref"]]);
    for (const row of bom.dependencies) {
      for (const ref of [row.ref, ...(row.dependsOn || [])]) {
        assert.ok(known.has(ref), ref);
      }
    }
  });

  it("links a gem to one that another directory holds", () => {
    assert.deepStrictEqual(dependsOn("pkg:gem/serverengine@2.4.0"), [
      "pkg:gem/logger@1.6.4",
    ]);
  });

  it("describes a PEAR package as any other component", () => {
    const component = bom.components.find(({ name }) => name === "XML_Util");
    assert.strictEqual(
      component.purl,
      "pkg:generic/pear.php.net/XML_Util@1.4.5",
    );
    assert.strictEqual(component.licenses[0].license.id, "BSD-3-Clause");
    assert.ok(
      component.properties.some(
        ({ name, value }) =>
          name === "cdx:purl:proposedType" && value === "pear",
      ),
    );
  });
});
