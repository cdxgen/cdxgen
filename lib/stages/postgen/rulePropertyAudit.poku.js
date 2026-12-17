/**
 * The audit rules read cdx: properties by name, and a rule that reads a
 * property no code path writes can never fire on cdxgen's own output
 * (issue #5083). This test lists every cdx: property the rule packs under
 * data/rules/ read and fails on any name no module under lib/ writes,
 * apart from computed names the template writers cover and the properties
 * an external plugin writes, which carry the reason on the allowlist.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

const repoRoot = fileURLToPath(new URL("../../..", import.meta.url));
const RULES_DIR = fileURLToPath(
  new URL("../../../data/rules/", import.meta.url),
);
const LIB_DIR = fileURLToPath(new URL("../../../lib/", import.meta.url));

// One property name: a cdx: prefix and at least two more segments.
const PROPERTY_NAME = /cdx:[a-zA-Z0-9]+(?::[A-Za-z0-9<>._+-]+)+/g;

const walk = (dir, filter) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      return walk(path, filter);
    }
    return filter(path) ? [path] : [];
  });

const ruleFiles = walk(RULES_DIR, (path) => /\.(yaml|yml)$/.test(path));
const libFiles = walk(
  LIB_DIR,
  (path) => path.endsWith(".js") && !path.includes(".poku."),
);

const readNames = new Map();
for (const file of ruleFiles) {
  const text = readFileSync(file, "utf-8");
  // Prose comments spell property names too; only the rules themselves read.
  const withoutComments = text
    .split("\n")
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");
  for (const match of withoutComments.matchAll(PROPERTY_NAME)) {
    readNames.set(match[0], file);
  }
}

const writtenNames = new Set();
for (const file of libFiles) {
  for (const match of readFileSync(file, "utf-8").matchAll(PROPERTY_NAME)) {
    writtenNames.add(match[0]);
  }
}

// Names lib builds by interpolation, kept as an explicit table: each entry
// names the file whose template writes the family, a text fragment that
// pins the template to the code, and the names the family covers. A
// fragment that quotes the writer's dollar ends there, so the lint rule
// against a curly interpolation inside a plain string stays quiet.
const templateWriters = [
  {
    description:
      "golem writes one cdx:go:godebug:<setting> property per setting of the DefaultGODEBUG line",
    file: join("lib", "ecosystems", "golem.js"),
    template: "cdx:go:godebug:$",
    names: ["cdx:go:godebug:tlsmlkem", "cdx:go:godebug:tlskyber"],
  },
  {
    description: "golem writes one cdx:golem:cgo<Count> property per cgo count",
    file: join("lib", "ecosystems", "golem.js"),
    template: "cdx:golem:cgo$",
    names: ["cdx:golem:cgoDirectiveCount", "cdx:golem:cgoUnloadedPackageCount"],
  },
  {
    description:
      "the shared memory-safety group writes cdx:<tool>:memorySafety:<fact> for golem, rusi and kosi",
    file: join("lib", "ecosystems", "memorySafety.js"),
    template: ":memorySafety:",
    names: ["golem", "rusi", "kosi"].flatMap((tool) =>
      ["ruleIds", "cwes", "findingCount", "maxConfidence"].map(
        (fact) => `cdx:${tool}:memorySafety:${fact}`,
      ),
    ),
  },
  {
    description:
      "the MCP inventory writes one cdx:mcp:capabilities:<capability> property per capability",
    file: join("lib", "inventory", "analyzer.js"),
    template: "cdx:mcp:capabilities:$",
    names: ["cdx:mcp:capabilities:tools"],
  },
  {
    description:
      "the ASAR reader writes one cdx:asar:js:capability:<capability> property per capability",
    file: join("lib", "ecosystems", "asarutils.js"),
    template: "cdx:asar:js:capability:$",
    names: [
      "cdx:asar:js:capability:dynamicImport",
      "cdx:asar:js:capability:fileAccess",
      "cdx:asar:js:capability:hardware",
      "cdx:asar:js:capability:network",
    ],
  },
  {
    description:
      "the GitHub Actions reader appends the hidden-unicode scan under the workflow prefix",
    file: join("lib", "inventory", "ciParsers", "githubActions.js"),
    template: "appendHiddenUnicodeProperties",
    names: [
      "cdx:github:workflow:hasHiddenUnicode",
      "cdx:github:workflow:hiddenUnicodeCodePoints",
      "cdx:github:workflow:hiddenUnicodeLineNumbers",
      "cdx:github:workflow:hiddenUnicodeInComments",
    ],
  },
  {
    description:
      "the host topology writes one cdx:hostview:<category>:count property per linked runtime category",
    file: join("lib", "inventory", "hostTopology.js"),
    template: "cdx:hostview:$",
    names: [
      "cdx:hostview:interface_addresses:count",
      "cdx:hostview:secureboot_certificates:count",
    ],
  },
  {
    description:
      "the JDK identity writes cdx:java:<fact> properties beside the vendor",
    file: join("lib", "inventory", "jdkIdentity.js"),
    template: "cdx:java:$",
    names: ["cdx:java:build", "cdx:java:vm"],
  },
  {
    description:
      "the systemd unit reader writes one cdx:service:<key> property per directive key",
    file: join("lib", "managers", "binary.js"),
    template: "cdx:service:$",
    names: ["cdx:service:ExecStart", "cdx:service:ExecStartPre"],
  },
];

// Properties only an external plugin writes, each with the reason. A rule
// over such a property fires on that plugin's documents, never on plain
// cdxgen output, and the reason says which plugin owns the namespace.
const pluginWritten = [
  {
    prefix: "cdx:hbom:",
    reason:
      "the hbom document the hbom plugin builds; the hbom rules audit that producer's own hardware namespace",
  },
  {
    prefix: "cdx:windows:authenticode:",
    reason:
      "written by the optional trustinspector helper's Authenticode inventory of a live Windows host",
  },
  {
    prefix: "cdx:windows:wdac:",
    reason:
      "written by the optional trustinspector helper's WDAC policy inventory",
  },
  {
    prefix: "cdx:darwin:codesign:",
    reason:
      "written by the optional trustinspector helper's code-signature inventory of a macOS host",
  },
  {
    prefix: "cdx:darwin:notarization:",
    reason:
      "written by the optional trustinspector helper's notarization inventory",
  },
];

describe("every cdx: property a rule reads has a writer", () => {
  it("found rules and writers to audit", () => {
    assert.ok(ruleFiles.length > 20, "the rule packs were read");
    assert.ok(readNames.size > 300, "the rule-read names were extracted");
    assert.ok(writtenNames.size > 1000, "the lib writers were extracted");
  });

  it("each template writer's template still sits in its file", () => {
    for (const writer of templateWriters) {
      const text = readFileSync(join(repoRoot, writer.file), "utf-8");
      assert.ok(
        text.includes(writer.template),
        `${writer.file} no longer contains '${writer.template}': the table entry needs its new spelling`,
      );
    }
  });

  it("no rule reads a cdx: property that no code path writes", () => {
    const covered = new Set([...writtenNames]);
    for (const writer of templateWriters) {
      for (const name of writer.names) {
        covered.add(name);
      }
    }
    const unwritten = [];
    for (const [name, file] of [...readNames.entries()].sort()) {
      if (covered.has(name)) {
        continue;
      }
      const plugin = pluginWritten.find((entry) =>
        name.startsWith(entry.prefix),
      );
      if (plugin) {
        continue;
      }
      unwritten.push(`${name} (read by ${file.replace(`${repoRoot}/`, "")})`);
    }
    assert.deepEqual(
      unwritten,
      [],
      "rule-read properties with no writer: add the writer, cover a computed name in templateWriters, or allowlist a plugin namespace with a reason",
    );
  });
});
