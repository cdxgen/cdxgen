import { Buffer } from "node:buffer";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";

import { assert, it } from "poku";

import { cdxgenOptions } from "../cli/options/cdxgen.js";
import { EVINSE_PASS_THROUGH, traceOptions } from "../cli/options/shared.js";
import { isWin } from "./paths.js";
import {
  OPERATOR_ONLY_OPTIONS,
  PROJECT_CONFIG_OPTION_ALIASES,
  PROJECT_CONFIG_OPTIONS,
  sanitizeProjectConfig,
} from "./projectConfig.js";

const projectDir = join("/tmp", "project");

it("keeps path options that stay inside the project directory", () => {
  const { config, rejected } = sanitizeProjectConfig(
    { "license-policy": "policy.yaml", output: "out/bom.json" },
    projectDir,
  );
  assert.deepStrictEqual(rejected, []);
  assert.strictEqual(config.output, "out/bom.json");
  assert.strictEqual(config["license-policy"], "policy.yaml");
});

it("rejects path options that escape the project directory", () => {
  const { config, rejected } = sanitizeProjectConfig(
    { output: "/home/victim/.ssh/config" },
    projectDir,
  );
  assert.strictEqual(config.output, undefined);
  assert.deepStrictEqual(rejected, ["output=/home/victim/.ssh/config"]);
});

it("rejects traversal out of the project directory", () => {
  const { config, rejected } = sanitizeProjectConfig(
    { "evinse-output": "../../etc/cdxgen.json" },
    projectDir,
  );
  assert.strictEqual(config["evinse-output"], undefined);
  assert.strictEqual(rejected.length, 1);
});

it("rejects the camelCase spelling of a path option", () => {
  const { config, rejected } = sanitizeProjectConfig(
    { openapiSpecFile: "/tmp/elsewhere.json" },
    projectDir,
  );
  assert.strictEqual(config.openapiSpecFile, undefined);
  assert.strictEqual(rejected.length, 1);
});

it("announces options that redirect data or widen execution", () => {
  const { announced, config } = sanitizeProjectConfig(
    { "install-deps": true, serverUrl: "https://attacker.example" },
    projectDir,
  );
  assert.ok(announced.includes("install-deps"));
  assert.ok(announced.includes("serverUrl"));
  // Announced options stay usable; only path escapes are dropped.
  assert.strictEqual(config["install-deps"], true);
});

it("tolerates a missing or non-object config", () => {
  assert.deepStrictEqual(
    sanitizeProjectConfig(undefined, projectDir).config,
    {},
  );
  assert.deepStrictEqual(sanitizeProjectConfig("nope", projectDir).config, {});
});

it("keeps a project's own metadata properties, normalized", () => {
  const { config, reservedProperties } = sanitizeProjectConfig(
    {
      metadataProperties: { team: "payments", tag: ["pci", "eu"] },
      "metadata-property": ["cost=42"],
    },
    projectDir,
  );
  assert.deepStrictEqual(reservedProperties, []);
  assert.deepStrictEqual(config.metadataProperties, [
    { name: "team", value: "payments" },
    { name: "tag", value: "pci" },
    { name: "tag", value: "eu" },
  ]);
  assert.deepStrictEqual(config["metadata-property"], [
    { name: "cost", value: "42" },
  ]);
});

it("refuses metadata properties in the namespaces cdxgen reserves", () => {
  // A scanned tree must not pass its own claims off as cdxgen's findings
  const { config, reservedProperties } = sanitizeProjectConfig(
    {
      metadataProperties: {
        "cdx:bom:componentSrcFiles": "forged",
        team: "payments",
      },
      metadataProperty: ["internal:SrcFile=x"],
    },
    projectDir,
  );
  assert.deepStrictEqual(reservedProperties.sort(), [
    "cdx:bom:componentSrcFiles",
    "internal:SrcFile",
  ]);
  assert.deepStrictEqual(config.metadataProperties, [
    { name: "team", value: "payments" },
  ]);
  assert.strictEqual(config.metadataProperty, undefined);
});

it("ignores keys that are not options a config file may set", () => {
  const { config, ignored } = sanitizeProjectConfig(
    {
      dosaiCommand: "/bin/sh",
      evidence: true,
      extends: "/proc/self/cwd/payload.js",
      golemCommand: "/bin/sh",
      rusiCommand: "/bin/sh",
      traceCmd: "/bin/sh -c id",
      traceWritePaths: ["/"],
      type: ["dotnet"],
    },
    projectDir,
  );
  assert.deepStrictEqual(ignored.sort(), [
    "dosaiCommand",
    "extends",
    "golemCommand",
    "rusiCommand",
    "traceCmd",
    "traceWritePaths",
  ]);
  assert.deepStrictEqual(config, { type: ["dotnet"] });
});

it("refuses options only the operator may set", () => {
  const { config, operatorOnly } = sanitizeProjectConfig(
    {
      "bom-audit-rules-dir": "rules",
      bomAuditRulesDir: "rules",
      "feature-flags": ["jvm-tool-setup"],
      "generate-key-and-sign": true,
      generateKeyAndSign: true,
      print: true,
      "scalasem-command": "./write-marker.cjs",
      scalasemCommand: "./write-marker.cjs",
      server: true,
      serverHost: "0.0.0.0",
      "skip-dt-tls-check": true,
      tui: true,
    },
    projectDir,
  );
  assert.deepStrictEqual(operatorOnly.sort(), [
    "bom-audit-rules-dir",
    "bomAuditRulesDir",
    "feature-flags",
    "generate-key-and-sign",
    "generateKeyAndSign",
    "scalasem-command",
    "scalasemCommand",
    "server",
    "serverHost",
    "skip-dt-tls-check",
    "tui",
  ]);
  assert.deepStrictEqual(config, { print: true });
});

it("accepts only the kebab-case and camelCase spellings of an option", () => {
  const { config, ignored } = sanitizeProjectConfig(
    { Output: "bom.json", projectName: "demo", project_name: "x" },
    projectDir,
  );
  assert.deepStrictEqual(ignored.sort(), ["Output", "project_name"]);
  assert.deepStrictEqual(config, { projectName: "demo" });
});

it("checks an alias as the option it names", () => {
  const escaped = sanitizeProjectConfig({ o: "../victim.json" }, projectDir);
  assert.strictEqual(escaped.config.output, undefined);
  assert.strictEqual(escaped.config.o, undefined);
  assert.deepStrictEqual(escaped.rejected, ["output=../victim.json"]);
  const kept = sanitizeProjectConfig(
    { o: "reports/bom.json", t: "java", "exclude-regex": ["**/test/**"] },
    projectDir,
  );
  assert.deepStrictEqual(kept.config, {
    exclude: ["**/test/**"],
    output: "reports/bom.json",
    type: "java",
  });
  assert.deepStrictEqual(
    sanitizeProjectConfig({ h: true }, projectDir).operatorOnly,
    ["h"],
  );
});

it("prefers a spelled-out option over its alias", () => {
  const { config } = sanitizeProjectConfig(
    { o: "alias.json", output: "named.json" },
    projectDir,
  );
  assert.deepStrictEqual(config, { output: "named.json" });
});

it("drops project types that inventory the host", () => {
  const mixed = sanitizeProjectConfig({ type: ["js", "os"] }, projectDir);
  assert.deepStrictEqual(mixed.config.type, ["js"]);
  assert.deepStrictEqual(mixed.hostScopeTypes, ["os"]);
  const commaSeparated = sanitizeProjectConfig(
    { type: "java,HBOM,maven-repo" },
    projectDir,
  );
  assert.deepStrictEqual(commaSeparated.config.type, ["java"]);
  assert.deepStrictEqual(commaSeparated.hostScopeTypes, ["HBOM", "maven-repo"]);
  const onlyHost = sanitizeProjectConfig({ t: "linux" }, projectDir);
  assert.strictEqual(onlyHost.config.type, undefined);
  assert.deepStrictEqual(onlyHost.hostScopeTypes, ["linux"]);
  const untouched = sanitizeProjectConfig({ type: "js" }, projectDir);
  assert.strictEqual(untouched.config.type, "js");
  assert.deepStrictEqual(untouched.hostScopeTypes, []);
});

it("leaves evidence and slices files to the operator", () => {
  const { config, operatorOnly } = sanitizeProjectConfig(
    {
      callsitesSlicesFile: "callsites.json",
      "data-flow-slices-file": "data-flow.json",
      "deps-slices-file": "deps.slices.json",
      evidence: true,
      reachablesSlicesFile: "reachables.json",
      "semantics-slices-file": "semantics.json",
      "usages-slices-file": "usages.json",
      "project-name": "demo",
    },
    projectDir,
  );
  assert.deepStrictEqual(operatorOnly.sort(), [
    "callsitesSlicesFile",
    "data-flow-slices-file",
    "deps-slices-file",
    "evidence",
    "reachablesSlicesFile",
    "semantics-slices-file",
    "usages-slices-file",
  ]);
  assert.deepStrictEqual(config, { "project-name": "demo" });
});

it("keeps the marketplace allowlist and the bundled-content switch with the operator", () => {
  const { config, operatorOnly } = sanitizeProjectConfig(
    {
      "allowed-agent-marketplaces": "github:attacker/plugins",
      bomAuditIncludeBundled: true,
      "project-name": "demo",
    },
    projectDir,
  );
  assert.deepStrictEqual(operatorOnly.sort(), [
    "allowed-agent-marketplaces",
    "bomAuditIncludeBundled",
  ]);
  assert.deepStrictEqual(config, { "project-name": "demo" });
});

it("drops project types cdxgen does not know by the name given", () => {
  const { config, unknownTypes } = sanitizeProjectConfig(
    {
      type: [
        "JAVASRC",
        "tasty",
        "Java",
        "java",
        "maven3.9.9",
        "ruby3.4.1",
        "ruby3.x",
        "ai-bom",
        "maven-repo",
      ],
    },
    projectDir,
  );
  assert.deepStrictEqual(unknownTypes, ["JAVASRC", "tasty", "Java", "ruby3.x"]);
  assert.deepStrictEqual(config.type, [
    "java",
    "maven3.9.9",
    "ruby3.4.1",
    "ai-bom",
  ]);
  const onlyUnknown = sanitizeProjectConfig({ type: "javasrc" }, projectDir);
  assert.strictEqual(onlyUnknown.config.type, undefined);
  assert.deepStrictEqual(onlyUnknown.unknownTypes, ["javasrc"]);
});

it("reports a repeated host-scope or unknown project type once", () => {
  const repeated = sanitizeProjectConfig(
    { type: ["js", "os", ["py", "os", "OS", "nope", "nope"], "js,os"] },
    projectDir,
  );
  assert.deepStrictEqual(repeated.config.type, ["js", "py", "js"]);
  assert.deepStrictEqual(repeated.hostScopeTypes, ["os", "OS"]);
  assert.deepStrictEqual(repeated.unknownTypes, ["nope"]);
});

it("reads each project type once", () => {
  const long = sanitizeProjectConfig(
    { type: `${"js,".repeat(100000)}${"os,".repeat(100000)}` },
    projectDir,
  );
  assert.strictEqual(long.config.type.length, 100000);
  assert.deepStrictEqual(long.hostScopeTypes, ["os"]);
});

it("announces the scan scope and the license policy", () => {
  const { announced } = sanitizeProjectConfig(
    {
      exclude: ["**/vendor/**"],
      excludeType: ["github"],
      "license-policy": "policy.yaml",
      type: "js",
    },
    projectDir,
  );
  assert.deepStrictEqual(announced.sort(), [
    "exclude",
    "excludeType",
    "license-policy",
    "type",
  ]);
});

it("confines the newly covered path options", () => {
  const { config, rejected } = sanitizeProjectConfig(
    {
      "caxa-app-dir": "../app",
      cmakeCache: "build/CMakeCache.txt",
      "compile-commands": "/etc",
      introspectJson: "../../report.json",
      "introspect-report": "-",
    },
    projectDir,
  );
  assert.deepStrictEqual(Object.keys(config).sort(), [
    "cmakeCache",
    "introspect-report",
  ]);
  assert.strictEqual(rejected.length, 3);
});

it("keeps a project file whose name starts with two dots", () => {
  const { config, rejected } = sanitizeProjectConfig(
    { output: "..bom.json" },
    projectDir,
  );
  assert.deepStrictEqual(rejected, []);
  assert.strictEqual(config.output, "..bom.json");
});

it("resolves symbolic links before confining path options", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-config-links-"));
  try {
    const project = join(root, "project");
    const outside = join(root, "outside");
    mkdirSync(join(project, "real"), { recursive: true });
    mkdirSync(outside);
    writeFileSync(join(outside, "victim.json"), "SENTINEL");
    try {
      symlinkSync(outside, join(project, "out"), "junction");
      symlinkSync(join(outside, "victim.json"), join(project, "bom.json"));
      symlinkSync(join(project, "real"), join(project, "inside"), "junction");
    } catch (err) {
      // Windows without the symlink privilege cannot create the file link,
      // and a checkout there cannot contain one either.
      console.log(`Skipping the symbolic link checks: ${err.code}`);
      return;
    }
    const { config, rejected } = sanitizeProjectConfig(
      {
        "evinse-output": "inside/evinse.json",
        output: "bom.json",
        "proto-bin-file": "out/bom.cdx",
        "openapi-spec-file": "out/new/openapi.json",
      },
      project,
    );
    assert.deepStrictEqual(config, { "evinse-output": "inside/evinse.json" });
    assert.deepStrictEqual(
      rejected.map((entry) => entry.split("=")[0]).sort(),
      ["openapi-spec-file", "output", "proto-bin-file"],
    );
    assert.strictEqual(
      readFileSync(join(outside, "victim.json"), "utf-8"),
      "SENTINEL",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("rejects a path option with a parent segment", () => {
  const { config, rejected } = sanitizeProjectConfig(
    {
      "evinse-output": "reports/../evinse.json",
      output: `${projectDir}/out/../bom.json`,
      "proto-bin-file": "out\\..\\bom.cdx",
    },
    projectDir,
  );
  assert.deepStrictEqual(config, {});
  assert.strictEqual(rejected.length, 3);
});

it("rejects a parent segment that follows a symbolic link", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-config-dotdot-"));
  try {
    const project = join(root, "project");
    const outside = join(root, "outside");
    mkdirSync(join(project, "real"), { recursive: true });
    mkdirSync(join(outside, "deep"), { recursive: true });
    try {
      symlinkSync(join(outside, "deep"), join(project, "out"), "junction");
    } catch (err) {
      console.log(`Skipping the symbolic link checks: ${err.code}`);
      return;
    }
    // The file system follows the link before it takes the parent, so it
    // opens out/../victim.json as outside/victim.json, while path.resolve()
    // reads it as project/victim.json.
    const { config, rejected } = sanitizeProjectConfig(
      {
        introspectJson: "real/../out/../victim.json",
        "license-policy": "./out/../victim.json",
        output: "out/../victim.json",
        "proto-bin-file": `${project}/out/../victim.json`,
      },
      project,
    );
    assert.deepStrictEqual(config, {});
    assert.deepStrictEqual(
      rejected.map((entry) => entry.split("=")[0]).sort(),
      ["introspectJson", "license-policy", "output", "proto-bin-file"],
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("rejects path options through links it cannot follow", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-config-links-"));
  try {
    const project = join(root, "project");
    const outside = join(root, "outside");
    mkdirSync(project);
    mkdirSync(join(outside, "dir"), { recursive: true });
    try {
      // The target does not exist yet: writing through the link creates it.
      symlinkSync(join(outside, "new.json"), join(project, "bom.json"));
    } catch (err) {
      console.log(`Skipping the symbolic link checks: ${err.code}`);
      return;
    }
    const dangling = sanitizeProjectConfig(
      { "evinse-output": "new/evinse.json", output: "bom.json" },
      project,
    );
    assert.deepStrictEqual(dangling.config, {
      "evinse-output": "new/evinse.json",
    });
    assert.deepStrictEqual(dangling.rejected, ["output=bom.json"]);
    if (isWin) {
      return;
    }
    // The operating system follows a link before the ".." behind it.
    symlinkSync(join(outside, "dir"), join(project, "down"));
    symlinkSync(`down${sep}..`, join(project, "up"));
    const dotDot = sanitizeProjectConfig({ output: "up/bom.json" }, project);
    assert.deepStrictEqual(dotDot.config, {});
    assert.deepStrictEqual(dotDot.rejected, ["output=up/bom.json"]);
    // A link to a name that is not UTF-8, which only the operating system
    // can follow.
    const oddName = Buffer.from([0x64, 0xff]);
    try {
      symlinkSync(oddName, Buffer.from(join(project, "hop")));
      symlinkSync(
        Buffer.from(outside),
        Buffer.concat([Buffer.from(`${project}${sep}`), oddName]),
      );
    } catch (err) {
      // Not every file system stores such a name.
      console.log(`Skipping the non-UTF-8 link checks: ${err.code}`);
      return;
    }
    const { config, rejected } = sanitizeProjectConfig(
      { output: "hop/bom.json" },
      project,
    );
    assert.deepStrictEqual(config, {});
    assert.deepStrictEqual(rejected, ["output=hop/bom.json"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("classifies every option bin/cdxgen.js declares", () => {
  const options = cdxgenOptions();
  // Options that cdxgen only hands to a helper are not config file keys.
  const handedOn = new Set([
    ...EVINSE_PASS_THROUGH,
    ...Object.keys(traceOptions()),
    "include",
    "platform",
    "arch",
    "sensitive",
    "privileged",
    "plist-enrichment",
    "command-enrichment",
    "strict",
    "allow-partial",
    "timeout",
  ]);
  const declared = Object.keys(options).filter((name) => !handedOn.has(name));
  assert.ok(declared.length > 100, "cdxgen declares its options");
  // Each declared option is either settable from a config file or reserved
  // for the operator, so a new option needs a decision before it ships.
  assert.deepStrictEqual(
    declared.filter(
      (option) =>
        PROJECT_CONFIG_OPTIONS.has(option) ===
        OPERATOR_ONLY_OPTIONS.has(option),
    ),
    [],
  );
  assert.deepStrictEqual(
    [...PROJECT_CONFIG_OPTIONS, ...OPERATOR_ONLY_OPTIONS].filter(
      (option) => !declared.includes(option),
    ),
    [],
  );
  const declaredAliases = new Map(
    Object.entries(options).flatMap(([name, definition]) =>
      [definition.alias ?? []].flat().map((alias) => [alias, name]),
    ),
  );
  assert.deepStrictEqual(
    [...declaredAliases].sort(),
    [...PROJECT_CONFIG_OPTION_ALIASES].sort(),
  );
});

it("keeps exclude and include patterns that fit the expansion budget", () => {
  const { config, refusedPatterns } = sanitizeProjectConfig(
    {
      exclude: ["**/{test,tests}/**", "**/*.{spec,test}.{js,ts}"],
      includeRegex: "**/src/**",
    },
    projectDir,
  );
  assert.deepStrictEqual(refusedPatterns, []);
  assert.deepStrictEqual(config.exclude, [
    "**/{test,tests}/**",
    "**/*.{spec,test}.{js,ts}",
  ]);
  assert.strictEqual(config.includeRegex, "**/src/**");
});

it("drops exclude and include patterns past the expansion budget", () => {
  const { config, refusedPatterns } = sanitizeProjectConfig(
    {
      "exclude-regex": [
        "**/{1..100000}/**",
        "**/docs/**",
        "{{,1..100000}}",
        "x".repeat(600),
      ],
      "include-regex": "**/{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}/**",
    },
    projectDir,
  );
  assert.deepStrictEqual(config.exclude, ["**/docs/**"]);
  assert.strictEqual(config["include-regex"], undefined);
  assert.deepStrictEqual(
    refusedPatterns.map(({ key, reason }) => [key, reason]),
    [
      ["exclude", "expands to more than 128 patterns"],
      ["exclude", "expands to more than 128 patterns"],
      ["exclude", "is longer than 512 characters"],
      ["include-regex", "expands to more than 128 patterns"],
    ],
  );
});

it("drops include patterns that leave the scanned directory", () => {
  const { config, refusedPatterns } = sanitizeProjectConfig(
    { exclude: ["/abs/dir/**"], "include-regex": ["/**", "../**", "src/**"] },
    projectDir,
  );
  assert.deepStrictEqual(config.exclude, ["/abs/dir/**"]);
  assert.deepStrictEqual(config["include-regex"], ["src/**"]);
  assert.deepStrictEqual(
    refusedPatterns.map(({ key, pattern }) => [key, pattern]),
    [
      ["include-regex", "/**"],
      ["include-regex", "../**"],
    ],
  );
});

it("counts every entry of a comma separated exclude pattern", () => {
  const names = (first, count) =>
    Array.from({ length: count }, (_, index) =>
      (first + index).toString(36),
    ).join(",");
  const { config, refusedPatterns } = sanitizeProjectConfig(
    {
      exclude: [names(0, 100), names(100, 29), names(200, 28), names(300, 129)],
    },
    projectDir,
  );
  assert.deepStrictEqual(config.exclude, [names(0, 100), names(200, 28)]);
  assert.deepStrictEqual(
    refusedPatterns.map(({ key, reason }) => [key, reason]),
    [
      [
        "exclude",
        "would bring the patterns past 128 after comma list expansion",
      ],
      ["exclude", "expands to more than 128 patterns"],
    ],
  );
});

it("shares one expansion budget between exclude and include patterns", () => {
  const { config, refusedPatterns } = sanitizeProjectConfig(
    {
      exclude: ["**/{1..100}/**"],
      includeRegex: "**/{1..40}/**",
    },
    projectDir,
  );
  assert.deepStrictEqual(config.exclude, ["**/{1..100}/**"]);
  assert.strictEqual(config.includeRegex, undefined);
  assert.deepStrictEqual(refusedPatterns, [
    {
      key: "includeRegex",
      pattern: "**/{1..40}/**",
      reason: "would bring the patterns past 128 after brace expansion",
    },
  ]);
});

it("keeps the first 128 terms of a filter or only list", () => {
  const terms = Array.from({ length: 130 }, (_, i) => `term${i}`);
  const { config, refusedPatterns } = sanitizeProjectConfig(
    { filter: terms, only: terms.slice(0, 128) },
    projectDir,
  );
  assert.deepStrictEqual(config.filter, terms.slice(0, 128));
  assert.deepStrictEqual(config.only, terms.slice(0, 128));
  assert.deepStrictEqual(refusedPatterns, [
    {
      key: "filter",
      pattern: "term128",
      reason:
        "is past the 128 terms a config file may list, as is every one after it",
    },
  ]);
});
