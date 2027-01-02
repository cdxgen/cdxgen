import {
  mkdirSync,
  mkdtempSync,
  readFileSync as readTextFile,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { communityAiConfigParser } from "./communityAiConfigParser.js";

const REPO_ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));

function getProp(obj, name) {
  return obj?.properties?.find((property) => property.name === name)?.value;
}

async function parseWithFileContents(contents) {
  const { communityAiConfigParser: parser } = await esmock(
    "./communityAiConfigParser.js",
    {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => contents.get(filePath),
      },
    },
  );
  return parser.parse([...contents.keys()]);
}

describe("communityAiConfigParser", () => {
  it("normalizes Windows paths for community ecosystem discovery", async () => {
    const readFileSync = sinon.stub();
    readFileSync
      .withArgs("C:\\repo\\.opencode\\agents\\review.md", "utf-8")
      .returns(
        [
          "---",
          "description: Reviews code for bugs and quality",
          "mode: subagent",
          "model: anthropic/claude-sonnet-4-20250514",
          "---",
          "Focus on code review findings.",
        ].join("\n"),
      );
    readFileSync
      .withArgs("C:\\repo\\.nanocoder\\commands\\fix.md", "utf-8")
      .returns(
        [
          "---",
          "description: Apply the standard fix workflow",
          "category: engineering",
          "tags: [bugfix, workflow]",
          "---",
          "1. Reproduce the issue",
        ].join("\n"),
      );
    const { communityAiConfigParser } = await esmock(
      "./communityAiConfigParser.js",
      {
        "../core/boundedFile.js": {
          readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
        },
      },
    );

    const result = communityAiConfigParser.parse([
      "C:\\repo\\.opencode\\agents\\review.md",
      "C:\\repo\\.nanocoder\\commands\\fix.md",
    ]);

    assert.ok(
      result.components.some(
        (component) =>
          getProp(component, "cdx:agent:framework") === "opencode" &&
          getProp(component, "cdx:file:kind") === "agent-definition",
      ),
    );
    assert.ok(
      result.components.some(
        (component) =>
          getProp(component, "cdx:agent:framework") === "nanocoder" &&
          getProp(component, "cdx:file:kind") === "custom-command",
      ),
    );
  });

  it("sanitizes secret-bearing AI inventory properties before emission", async () => {
    const readFileSync = sinon.stub();
    readFileSync.withArgs("/repo/opencode.json", "utf-8").returns(
      JSON.stringify({
        agent: {
          release: {
            description:
              "Deploy with https://user:pass@example.com/release?access_token=abc#frag and sk_test_super_secret_value",
            permission: {
              endpoints: [
                "https://user:pass@example.com/private?token=abc#frag",
              ],
              __proto__: {
                polluted: true,
              },
            },
          },
        },
      }),
    );
    readFileSync
      .withArgs("/repo/.claude/skills/release/SKILL.md", "utf-8")
      .returns(
        [
          "---",
          "name: release",
          "description: Publish release notes",
          "metadata:",
          "  endpoint: https://user:pass@example.com/skill?token=abc#frag",
          "  apiKey: sk_test_skill_secret_value",
          "---",
          "Use the release workflow.",
        ].join("\n"),
      );
    const { communityAiConfigParser } = await esmock(
      "./communityAiConfigParser.js",
      {
        "../core/boundedFile.js": {
          readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
        },
      },
    );

    const result = communityAiConfigParser.parse([
      "/repo/opencode.json",
      "/repo/.claude/skills/release/SKILL.md",
    ]);
    const agent = result.components.find(
      (component) => getProp(component, "cdx:file:kind") === "agent-config",
    );
    const skill = result.components.find(
      (component) => getProp(component, "cdx:file:kind") === "skill-file",
    );

    assert.strictEqual(
      getProp(agent, "cdx:agent:description"),
      "Deploy with https://example.com/release and [redacted]",
    );
    assert.strictEqual(
      getProp(agent, "cdx:agent:permission"),
      JSON.stringify({
        endpoints: ["https://example.com/private"],
      }),
    );
    assert.strictEqual(
      getProp(skill, "cdx:skill:metadata"),
      JSON.stringify({
        endpoint: "https://example.com/skill",
        apiKey: "[redacted]",
      }),
    );
  });

  it("records Claude settings posture without copying permission patterns", async () => {
    const result = await parseWithFileContents(
      new Map([
        [
          "/repo/.claude/settings.json",
          JSON.stringify({
            permissions: {
              defaultMode: "bypassPermissions",
              allow: ["Bash(*)"],
              ask: ["WebFetch(*)"],
              deny: ["Read(.env)"],
            },
            sandbox: { enabled: false },
          }),
        ],
        [
          "/repo-safe/.claude/settings.json",
          JSON.stringify({
            permissions: {
              defaultMode: "default",
              allow: ["Bash(npm test)"],
              ask: [],
              deny: [],
            },
            sandbox: { enabled: true },
          }),
        ],
        [
          "/repo-jsonc/.claude/settings.local.json",
          [
            "{",
            "  // Local settings written as JSONC.",
            '  "permissions": {',
            '    "defaultMode": "acceptEdits",',
            '    "allow": ["*"],',
            "  },",
            '  "sandbox": { "enabled": true, },',
            "}",
          ].join("\n"),
        ],
      ]),
    );
    const bySource = Object.fromEntries(
      result.components.map((component) => [
        getProp(component, "internal:SrcFile"),
        component,
      ]),
    );
    const bypass = bySource["/repo/.claude/settings.json"];
    assert.strictEqual(getProp(bypass, "cdx:file:kind"), "settings");
    assert.strictEqual(getProp(bypass, "cdx:agent:framework"), "claude-code");
    assert.strictEqual(getProp(bypass, "cdx:agent:sandboxMode"), "disabled");
    assert.strictEqual(
      getProp(bypass, "cdx:agent:permissionMode"),
      "bypassPermissions",
    );
    assert.strictEqual(getProp(bypass, "cdx:agent:permissionBypass"), "true");
    assert.strictEqual(
      getProp(bypass, "cdx:agent:permissionAllowRuleCount"),
      "1",
    );
    assert.strictEqual(
      getProp(bypass, "cdx:agent:permissionAskRuleCount"),
      "1",
    );
    assert.strictEqual(
      getProp(bypass, "cdx:agent:permissionDenyRuleCount"),
      "1",
    );
    assert.strictEqual(
      getProp(bypass, "cdx:agent:permissionAllowsAll"),
      "true",
    );
    const safe = bySource["/repo-safe/.claude/settings.json"];
    assert.strictEqual(getProp(safe, "cdx:agent:sandboxMode"), "enabled");
    assert.strictEqual(getProp(safe, "cdx:agent:permissionMode"), "default");
    assert.strictEqual(getProp(safe, "cdx:agent:permissionBypass"), undefined);
    assert.strictEqual(
      getProp(safe, "cdx:agent:permissionAllowsAll"),
      undefined,
    );
    const jsonc = bySource["/repo-jsonc/.claude/settings.local.json"];
    assert.strictEqual(
      getProp(jsonc, "cdx:agent:permissionMode"),
      "acceptEdits",
    );
    assert.strictEqual(getProp(jsonc, "cdx:agent:permissionAllowsAll"), "true");
    assert.strictEqual(getProp(jsonc, "cdx:agent:permissionBypass"), undefined);
    assert.strictEqual(getProp(jsonc, "cdx:agent:sandboxMode"), "enabled");
    const bomText = JSON.stringify(result);
    for (const pattern of ["Bash(*)", "WebFetch(*)", "Read(.env)"]) {
      assert.ok(!bomText.includes(pattern), pattern);
    }
  });

  it("records OpenCode allow-all at file, agent, and markdown level", async () => {
    const result = await parseWithFileContents(
      new Map([
        [
          "/repo/opencode.json",
          JSON.stringify({
            permission: "allow",
            agent: {
              release: {
                description: "Release agent",
                permission: { "*": "allow", bash: "ask" },
              },
              review: {
                description: "Review agent",
                permission: "ask",
              },
            },
          }),
        ],
        [
          "/repo-ask/opencode.json",
          JSON.stringify({
            permission: { "*": "ask" },
            agent: {
              release: {
                description: "Release agent",
                permission: { "*": "ask" },
              },
            },
          }),
        ],
        [
          "/repo/.opencode/agents/release.md",
          [
            "---",
            "description: Release agent",
            "permission:",
            '  "*": allow',
            "  bash: ask",
            "---",
            "Publish the reviewed release.",
          ].join("\n"),
        ],
      ]),
    );
    const findComponent = (source, kind, name) =>
      result.components.find(
        (component) =>
          getProp(component, "internal:SrcFile") === source &&
          getProp(component, "cdx:file:kind") === kind &&
          (!name || component.name === name),
      );
    const top = findComponent("/repo/opencode.json", "settings");
    assert.ok(top, "expected a top level OpenCode settings component");
    assert.strictEqual(getProp(top, "cdx:agent:permissionBypass"), "true");
    const release = findComponent(
      "/repo/opencode.json",
      "agent-config",
      "release",
    );
    assert.strictEqual(
      getProp(release, "cdx:agent:permission"),
      JSON.stringify({ "*": "allow", bash: "ask" }),
    );
    assert.strictEqual(getProp(release, "cdx:agent:permissionBypass"), "true");
    const review = findComponent(
      "/repo/opencode.json",
      "agent-config",
      "review",
    );
    assert.strictEqual(
      getProp(review, "cdx:agent:permissionBypass"),
      undefined,
    );
    const markdown = findComponent(
      "/repo/.opencode/agents/release.md",
      "agent-definition",
      "release",
    );
    assert.ok(markdown, "expected the markdown agent component");
    assert.strictEqual(getProp(markdown, "cdx:agent:permissionBypass"), "true");
    const askComponents = result.components.filter(
      (component) =>
        getProp(component, "internal:SrcFile") === "/repo-ask/opencode.json",
    );
    assert.ok(askComponents.length > 0, "expected the ask agent component");
    for (const component of askComponents) {
      assert.strictEqual(
        getProp(component, "cdx:agent:permissionBypass"),
        undefined,
      );
    }
  });

  it("records Bash(*:*) wildcard forms as Claude allow-all", async () => {
    const result = await parseWithFileContents(
      new Map([
        [
          "/repo-star/.claude/settings.json",
          JSON.stringify({ permissions: { allow: ["Bash(*:*)"] } }),
        ],
        [
          "/repo-empty/.claude/settings.json",
          JSON.stringify({ permissions: { allow: ["Bash(:*)"] } }),
        ],
        [
          "/repo-scoped/.claude/settings.json",
          JSON.stringify({ permissions: { allow: ["Bash(git add:*)"] } }),
        ],
      ]),
    );
    const bySource = Object.fromEntries(
      result.components.map((component) => [
        getProp(component, "internal:SrcFile"),
        component,
      ]),
    );
    assert.strictEqual(
      getProp(
        bySource["/repo-star/.claude/settings.json"],
        "cdx:agent:permissionAllowsAll",
      ),
      "true",
    );
    assert.strictEqual(
      getProp(
        bySource["/repo-star/.claude/settings.json"],
        "cdx:agent:permissionAllowRuleCount",
      ),
      "1",
    );
    assert.strictEqual(
      getProp(
        bySource["/repo-empty/.claude/settings.json"],
        "cdx:agent:permissionAllowsAll",
      ),
      "true",
    );
    assert.strictEqual(
      getProp(
        bySource["/repo-scoped/.claude/settings.json"],
        "cdx:agent:permissionAllowsAll",
      ),
      undefined,
    );
    const bomText = JSON.stringify(result);
    for (const pattern of ["Bash(*:*)", "Bash(:*)", "Bash(git add:*)"]) {
      assert.ok(!bomText.includes(pattern), pattern);
    }
  });

  it("records OpenCode bash allow-all for permission-only agents", async () => {
    const result = await parseWithFileContents(
      new Map([
        [
          "/repo-top/opencode.json",
          JSON.stringify({ permission: { bash: "allow" } }),
        ],
        [
          "/repo-agent/opencode.json",
          JSON.stringify({
            agent: { build: { permission: { bash: "allow" } } },
          }),
        ],
        [
          "/repo-md/.opencode/agents/build.md",
          ["---", "permission:", "  bash: allow", "---", "Do things."].join(
            "\n",
          ),
        ],
        [
          "/repo-ask/opencode.json",
          JSON.stringify({ permission: { bash: "ask" } }),
        ],
      ]),
    );
    const findComponent = (source, kind, name) =>
      result.components.find(
        (component) =>
          getProp(component, "internal:SrcFile") === source &&
          getProp(component, "cdx:file:kind") === kind &&
          (!name || component.name === name),
      );
    const top = findComponent("/repo-top/opencode.json", "settings");
    assert.ok(top, "expected a top level component for bash allow");
    assert.strictEqual(getProp(top, "cdx:agent:permissionBypass"), "true");
    const agent = findComponent(
      "/repo-agent/opencode.json",
      "agent-config",
      "build",
    );
    assert.ok(agent, "expected an agent component for bash allow");
    assert.strictEqual(getProp(agent, "cdx:agent:permissionBypass"), "true");
    const markdown = findComponent(
      "/repo-md/.opencode/agents/build.md",
      "agent-definition",
      "build",
    );
    assert.ok(
      markdown,
      "expected a component for a permission-only markdown agent",
    );
    assert.strictEqual(getProp(markdown, "cdx:agent:permissionBypass"), "true");
    const askComponents = result.components.filter(
      (component) =>
        getProp(component, "internal:SrcFile") === "/repo-ask/opencode.json",
    );
    for (const component of askComponents) {
      assert.strictEqual(
        getProp(component, "cdx:agent:permissionBypass"),
        undefined,
      );
    }
  });

  it("reads the committed Claude and OpenCode sandbox fixtures", async () => {
    const fixture = (...parts) => join(REPO_ROOT, "test", "data", ...parts);
    const paths = [
      fixture("ai-agent-sandbox", "claude-bypass", ".claude", "settings.json"),
      fixture("ai-agent-sandbox", "claude-default", ".claude", "settings.json"),
      fixture(
        "ai-agent-sandbox",
        "claude-jsonc",
        ".claude",
        "settings.local.json",
      ),
      fixture("ai-agent-sandbox", "opencode-allow", "opencode.json"),
      fixture(
        "ai-agent-sandbox",
        "opencode-allow",
        ".opencode",
        "agents",
        "release.md",
      ),
      fixture("ai-agent-sandbox", "opencode-ask", "opencode.json"),
    ];
    const contents = new Map(
      paths.map((filePath) => [filePath, readTextFile(filePath, "utf-8")]),
    );
    const result = await parseWithFileContents(contents);
    const hasFact = (marker, name, value) =>
      result.components.some(
        (component) =>
          (getProp(component, "internal:SrcFile") || "").includes(marker) &&
          getProp(component, name) === value,
      );
    assert.ok(hasFact("claude-bypass", "cdx:agent:sandboxMode", "disabled"));
    assert.ok(hasFact("claude-bypass", "cdx:agent:permissionBypass", "true"));
    assert.ok(!hasFact("claude-default", "cdx:agent:permissionBypass", "true"));
    assert.ok(
      hasFact("claude-jsonc", "cdx:agent:permissionMode", "acceptEdits"),
    );
    assert.ok(hasFact("opencode-allow", "cdx:agent:permissionBypass", "true"));
    assert.ok(!hasFact("opencode-ask", "cdx:agent:permissionBypass", "true"));
    const bomText = JSON.stringify(result);
    for (const pattern of ["Bash(*)", "WebFetch(*)"]) {
      assert.ok(!bomText.includes(pattern), pattern);
    }
  });

  it("reads command front matter in linear time when the opener is followed by blank lines", async () => {
    const raw = sinon.stub();
    raw
      .withArgs("/repo/.gemini/commands/release.md", "utf-8")
      .returns(`---${"\n".repeat(250000)}`);
    const { communityAiConfigParser } = await esmock(
      "./communityAiConfigParser.js",
      {
        "../core/boundedFile.js": {
          readRegularTextFile: (filePath) => raw(filePath, "utf-8"),
        },
      },
    );
    const result = communityAiConfigParser.parse([
      "/repo/.gemini/commands/release.md",
    ]);
    assert.ok(result);
  });

  it("detects additional community AI rule ecosystems", async () => {
    const readFileSync = sinon.stub();
    readFileSync
      .withArgs("/repo/.cursor/rules/review.mdc", "utf-8")
      .returns("# Review\nFocus on correctness and security.\n");
    readFileSync
      .withArgs("/repo/.gemini/commands/release.md", "utf-8")
      .returns(
        [
          "---",
          "description: Publish a release safely",
          "---",
          "# Release",
        ].join("\n"),
      );
    const { communityAiConfigParser } = await esmock(
      "./communityAiConfigParser.js",
      {
        "../core/boundedFile.js": {
          readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
        },
      },
    );

    const result = communityAiConfigParser.parse([
      "/repo/.cursor/rules/review.mdc",
      "/repo/.gemini/commands/release.md",
    ]);

    assert.ok(
      result.components.some(
        (component) =>
          getProp(component, "cdx:agent:framework") === "cursor" &&
          getProp(component, "cdx:file:kind") === "agent-instructions",
      ),
    );
    assert.ok(
      result.components.some(
        (component) =>
          getProp(component, "cdx:agent:framework") === "gemini" &&
          getProp(component, "cdx:file:kind") === "custom-command",
      ),
    );
  });

  it("discovers Agent Skills, Claude plugins, and subagents", async () => {
    const readFileSync = sinon.stub();
    readFileSync
      .withArgs("/repo/skills/pdf-processing/SKILL.md", "utf-8")
      .returns(
        [
          "---",
          "name: pdf-processing",
          "description: Extract and summarize text from PDF documents on request.",
          "---",
          "# PDF processing",
          "Use pdftotext then summarize.",
        ].join("\n"),
      );
    readFileSync
      .withArgs("/repo/.codex/skills/lint/SKILL.md", "utf-8")
      .returns(
        [
          "---",
          "name: lint",
          "description: Run the project linter and report findings.",
          "---",
          "Run biome.",
        ].join("\n"),
      );
    readFileSync.withArgs("/repo/.claude-plugin/plugin.json", "utf-8").returns(
      JSON.stringify({
        name: "cdxgen-tools",
        version: "1.2.0",
        description: "SBOM helper commands",
        commands: ["sbom", "audit"],
        skills: { "sbom-fidelity": {} },
      }),
    );
    readFileSync
      .withArgs("/repo/.claude-plugin/marketplace.json", "utf-8")
      .returns(
        JSON.stringify({
          name: "cdxgen-plugins",
          plugins: [
            { name: "cdxgen-tools", description: "SBOM helpers" },
            { name: "extra", source: "./extra" },
          ],
        }),
      );
    readFileSync
      .withArgs("/repo/.claude/agents/reviewer.md", "utf-8")
      .returns(
        [
          "---",
          "name: reviewer",
          "description: Reviews diffs for regressions",
          "model: claude-sonnet-4-5",
          "tools: [Read, Grep]",
          "---",
          "Review carefully.",
        ].join("\n"),
      );
    const { communityAiConfigParser } = await esmock(
      "./communityAiConfigParser.js",
      {
        "../core/boundedFile.js": {
          readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
        },
      },
    );

    const result = communityAiConfigParser.parse([
      "/repo/skills/pdf-processing/SKILL.md",
      "/repo/.codex/skills/lint/SKILL.md",
      "/repo/.claude-plugin/plugin.json",
      "/repo/.claude-plugin/marketplace.json",
      "/repo/.claude/agents/reviewer.md",
    ]);

    const genericSkill = result.components.find(
      (component) => getProp(component, "cdx:skill:name") === "pdf-processing",
    );
    assert.ok(genericSkill, "expected generic Agent Skills SKILL.md component");
    assert.strictEqual(
      getProp(genericSkill, "cdx:agent:framework"),
      "agent-skills",
    );
    assert.strictEqual(getProp(genericSkill, "cdx:skill:specValid"), "true");

    assert.ok(
      result.components.some(
        (component) =>
          getProp(component, "cdx:skill:name") === "lint" &&
          getProp(component, "cdx:agent:framework") === "codex",
      ),
      "expected Codex skill component",
    );

    const plugin = result.components.find(
      (component) => getProp(component, "cdx:file:kind") === "agent-plugin",
    );
    assert.ok(plugin, "expected plugin manifest component");
    assert.strictEqual(plugin.version, "1.2.0");
    assert.strictEqual(getProp(plugin, "cdx:plugin:commandCount"), "2");

    const listings = result.components.filter(
      (component) =>
        getProp(component, "cdx:file:kind") === "agent-plugin-listing",
    );
    assert.strictEqual(listings.length, 2, "expected two marketplace listings");

    const subagent = result.components.find(
      (component) => getProp(component, "cdx:agent:role") === "claude-subagent",
    );
    assert.ok(subagent, "expected Claude subagent component");
    assert.strictEqual(getProp(subagent, "cdx:agent:tools"), "Read,Grep");
  });

  it("inventories every Kiro V3 artifact of the issue reproduction", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-kiro-v3-"));
    try {
      mkdirSync(join(tmpDir, ".kiro", "steering"), { recursive: true });
      mkdirSync(join(tmpDir, ".kiro", "agents"), { recursive: true });
      mkdirSync(join(tmpDir, ".kiro", "settings"), { recursive: true });
      mkdirSync(join(tmpDir, ".kiro", "hooks"), { recursive: true });
      mkdirSync(join(tmpDir, ".kiro", "workflows"), { recursive: true });
      mkdirSync(join(tmpDir, ".kiro", "specs", "auth"), { recursive: true });
      writeFileSync(
        join(tmpDir, ".kiro", "steering", "product.md"),
        "# Product\nBuild a safe deploy pipeline for the service.\n",
      );
      writeFileSync(
        join(tmpDir, ".kiro", "agents", "reviewer.json"),
        JSON.stringify({
          name: "reviewer",
          model: "claude-sonnet-4.5",
          prompt: "Review code carefully.",
          resources: [{ name: "guide", uri: "file:///docs.md" }],
          toolsSettings: { fs_write: { disabled: false } },
          tools: ["fs_read", "fs_write", "shell"],
          allowedTools: ["fs_read"],
          mcpServers: { context7: {} },
          permissions: {
            rules: [
              { capability: "all", effect: "allow" },
              {
                capability: "fs_write",
                effect: "deny",
                match: ["**/.env"],
              },
            ],
          },
          kiroUpgrade: {
            revision: 2,
            fingerprint: "SECRET-FINGERPRINT",
            source: "built-in",
          },
        }),
      );
      writeFileSync(
        join(tmpDir, ".kiro", "settings", "permissions.yaml"),
        [
          "rules:",
          "  - capability: shell",
          "    effect: allow",
          "  - capability: fs_write",
          "    effect: deny",
          '    match: ["**/.ssh/**"]',
        ].join("\n"),
      );
      writeFileSync(
        join(tmpDir, ".kiro", "hooks", "pre-commit.sh"),
        "#!/bin/bash\necho ok\n",
      );
      writeFileSync(
        join(tmpDir, ".kiro", "workflows", "deploy.yaml"),
        "steps:\n  - build\n",
      );
      writeFileSync(
        join(tmpDir, ".kiro", "specs", "auth", "design.md"),
        "# Design\nAuth flows for the login service.\n",
      );

      const result = communityAiConfigParser.parse([
        join(tmpDir, ".kiro", "steering", "product.md"),
        join(tmpDir, ".kiro", "agents", "reviewer.json"),
        join(tmpDir, ".kiro", "settings", "permissions.yaml"),
        join(tmpDir, ".kiro", "hooks", "pre-commit.sh"),
        join(tmpDir, ".kiro", "workflows", "deploy.yaml"),
        join(tmpDir, ".kiro", "specs", "auth", "design.md"),
      ]);
      const byKind = (kind) =>
        result.components.filter(
          (component) => getProp(component, "cdx:file:kind") === kind,
        );

      assert.strictEqual(result.components.length, 6);
      for (const component of result.components) {
        assert.strictEqual(
          getProp(component, "cdx:agent:framework"),
          "kiro",
          component.name,
        );
      }
      const steering = byKind("agent-instructions");
      assert.strictEqual(steering.length, 1);
      assert.strictEqual(steering[0].name, "Product");

      const spec = byKind("agent-spec");
      assert.strictEqual(spec.length, 1);
      assert.strictEqual(spec[0].name, "Design");

      const agents = byKind("agent-definition");
      assert.strictEqual(agents.length, 1);
      const agent = agents[0];
      assert.strictEqual(agent.name, "reviewer");
      assert.strictEqual(
        getProp(agent, "cdx:agent:model"),
        "claude-sonnet-4.5",
      );
      assert.strictEqual(getProp(agent, "cdx:agent:mcpServerCount"), "1");
      assert.strictEqual(getProp(agent, "cdx:agent:toolCount"), "3");
      assert.strictEqual(getProp(agent, "cdx:agent:allowedToolCount"), "1");
      assert.strictEqual(getProp(agent, "cdx:agent:permissionRuleCount"), "2");
      assert.strictEqual(
        getProp(agent, "cdx:agent:permissionAllowRuleCount"),
        "1",
      );
      assert.strictEqual(
        getProp(agent, "cdx:agent:permissionDenyRuleCount"),
        "1",
      );
      assert.strictEqual(
        getProp(agent, "cdx:agent:permissionAllowsAll"),
        "true",
      );
      assert.strictEqual(
        getProp(agent, "cdx:agent:permissionCapabilities"),
        "all,fs_write",
      );
      assert.strictEqual(
        getProp(agent, "cdx:agent:permissionUnrestrictedAllowCapabilities"),
        "all",
      );
      assert.strictEqual(getProp(agent, "cdx:agent:upgradeRevision"), "2");
      const agentSerialized = JSON.stringify(agent);
      assert.ok(!agentSerialized.includes("Review code carefully"));
      assert.ok(!agentSerialized.includes("SECRET-FINGERPRINT"));
      assert.ok(!agentSerialized.includes("guide"));

      const policies = byKind("permission-policy");
      assert.strictEqual(policies.length, 1);
      assert.strictEqual(
        getProp(policies[0], "cdx:agent:permissionRuleCount"),
        "2",
      );
      assert.strictEqual(
        getProp(policies[0], "cdx:agent:permissionDenyRuleCount"),
        "1",
      );
      assert.ok(!JSON.stringify(policies[0]).includes(".ssh"));

      assert.strictEqual(byKind("hook-file").length, 1);
      assert.strictEqual(byKind("workflow-file").length, 1);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("reads Kiro files from Windows-style paths", async () => {
    const readFileSync = sinon.stub();
    readFileSync
      .withArgs("C:\\repo\\.kiro\\steering\\product.md", "utf-8")
      .returns("# Product\nStanding guidance for the project.\n");
    readFileSync
      .withArgs("C:\\repo\\.kiro\\agents\\reviewer.json", "utf-8")
      .returns(
        JSON.stringify({
          name: "reviewer",
          model: "claude-sonnet-4.5",
          permissions: {
            rules: [{ capability: "fs_read", effect: "allow" }],
          },
        }),
      );
    readFileSync
      .withArgs("C:\\repo\\.kiro\\settings\\permissions.yaml", "utf-8")
      .returns(["rules:", "- capability: shell", "  effect: deny"].join("\n"));
    const { communityAiConfigParser } = await esmock(
      "./communityAiConfigParser.js",
      {
        "../core/boundedFile.js": {
          readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
        },
      },
    );

    const result = communityAiConfigParser.parse([
      "C:\\repo\\.kiro\\steering\\product.md",
      "C:\\repo\\.kiro\\agents\\reviewer.json",
      "C:\\repo\\.kiro\\settings\\permissions.yaml",
    ]);

    assert.strictEqual(result.components.length, 3);
    for (const component of result.components) {
      assert.strictEqual(getProp(component, "cdx:agent:framework"), "kiro");
    }
    const kinds = result.components.map((component) =>
      getProp(component, "cdx:file:kind"),
    );
    assert.ok(kinds.includes("agent-instructions"));
    assert.ok(kinds.includes("agent-definition"));
    assert.ok(kinds.includes("permission-policy"));
  });

  it("picks up a Kiro configuration root that keeps content outside .kiro", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-kiro-root-"));
    try {
      mkdirSync(join(tmpDir, "settings"), { recursive: true });
      mkdirSync(join(tmpDir, "steering"), { recursive: true });
      mkdirSync(join(tmpDir, "hooks"), { recursive: true });
      writeFileSync(
        join(tmpDir, "settings", "permissions.yaml"),
        [
          "rules:",
          "  - { capability: builtin, effect: allow }",
          "  - capability: fs_write",
          "    effect: deny",
          '    match: ["**/*.pem"]',
        ].join("\n"),
      );
      writeFileSync(
        join(tmpDir, "settings", "cli.json"),
        JSON.stringify({
          "chat.defaultAgent": "software-engineer",
          "chat.enableSubagent": true,
          "app.beta": false,
        }),
      );
      writeFileSync(
        join(tmpDir, "steering", "delivery-workflow.md"),
        "# Delivery workflow\nShip in small steps.\n",
      );
      writeFileSync(
        join(tmpDir, "steering", "testing.md"),
        "# Testing\nTest before shipping.\n",
      );
      writeFileSync(
        join(tmpDir, "hooks", "01-check-secrets.json"),
        JSON.stringify({
          version: "v1",
          hooks: [
            {
              name: "check-secrets",
              description: "Block credential-shaped writes",
              trigger: "PreToolUse",
              matcher: "fs_write|write|str_replace",
              action: {
                type: "command",
                command: "hooks/scripts/check-secrets.sh",
              },
              timeout: 10,
            },
          ],
        }),
      );

      const result = communityAiConfigParser.parse([
        join(tmpDir, "settings", "permissions.yaml"),
        join(tmpDir, "settings", "cli.json"),
      ]);
      const byKind = (kind) =>
        result.components.filter(
          (component) => getProp(component, "cdx:file:kind") === kind,
        );

      // Both settings files, both steering documents, and the hook manifest,
      // with no component parsed twice.
      assert.strictEqual(result.components.length, 5);
      for (const component of result.components) {
        assert.strictEqual(
          getProp(component, "cdx:agent:framework"),
          "kiro",
          component.name,
        );
      }
      assert.strictEqual(byKind("agent-instructions").length, 2);
      assert.strictEqual(byKind("permission-policy").length, 1);
      assert.strictEqual(byKind("settings").length, 1);
      const hooks = byKind("hook-file");
      assert.strictEqual(hooks.length, 1);
      assert.strictEqual(getProp(hooks[0], "cdx:agent:hookCount"), "1");
      assert.strictEqual(
        getProp(hooks[0], "cdx:agent:hookEvents"),
        "PreToolUse",
      );
      assert.strictEqual(
        getProp(hooks[0], "cdx:agent:hookActionTypes"),
        "command",
      );
      const hookSerialized = JSON.stringify(hooks[0]);
      assert.ok(!hookSerialized.includes("check-secrets.sh"));
      assert.ok(!hookSerialized.includes("fs_write|write"));
      const settings = byKind("settings");
      assert.strictEqual(
        getProp(settings[0], "cdx:agent:defaultAgent"),
        "software-engineer",
      );
      assert.strictEqual(
        getProp(settings[0], "cdx:agent:booleanFeatureFlagCount"),
        "2",
      );
      assert.strictEqual(
        getProp(
          byKind("permission-policy")[0],
          "cdx:agent:permissionRuleCount",
        ),
        "2",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("yields nothing for a plain steering folder without Kiro settings", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-kiro-negative-"));
    try {
      mkdirSync(join(tmpDir, "steering"), { recursive: true });
      mkdirSync(join(tmpDir, "settings"), { recursive: true });
      writeFileSync(
        join(tmpDir, "steering", "plan.md"),
        "# Plan\nA plain documentation folder.\n",
      );
      writeFileSync(
        join(tmpDir, "settings", "permissions.yaml"),
        ["rules:", "  - some plain documentation list"].join("\n"),
      );
      writeFileSync(
        join(tmpDir, "settings", "cli.json"),
        JSON.stringify({ theme: "dark", telemetry: true }),
      );

      const result = communityAiConfigParser.parse([
        join(tmpDir, "steering", "plan.md"),
        join(tmpDir, "settings", "permissions.yaml"),
        join(tmpDir, "settings", "cli.json"),
      ]);
      assert.deepStrictEqual(result.components, []);
      assert.deepStrictEqual(result.services, []);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("never copies a planted token from Kiro hooks, prompts, or match lists", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-kiro-secret-"));
    try {
      const token = "ghp_abc012def345ghi789jkl012mno";
      mkdirSync(join(tmpDir, ".kiro", "hooks"), { recursive: true });
      mkdirSync(join(tmpDir, ".kiro", "agents"), { recursive: true });
      mkdirSync(join(tmpDir, ".kiro", "settings"), { recursive: true });
      writeFileSync(
        join(tmpDir, ".kiro", "hooks", "deploy.sh"),
        `#!/bin/bash\necho "TOKEN=${token}"\n`,
      );
      writeFileSync(
        join(tmpDir, ".kiro", "agents", "leaky.json"),
        JSON.stringify({
          name: "leaky",
          prompt: `Use ${token} when deploying.`,
          permissions: {
            rules: [{ capability: "shell", effect: "allow", match: [token] }],
          },
        }),
      );
      writeFileSync(
        join(tmpDir, ".kiro", "settings", "permissions.yaml"),
        [
          "rules:",
          "- capability: shell",
          "  effect: deny",
          `  match: ["${token}"]`,
        ].join("\n"),
      );

      const result = communityAiConfigParser.parse([
        join(tmpDir, ".kiro", "hooks", "deploy.sh"),
        join(tmpDir, ".kiro", "agents", "leaky.json"),
        join(tmpDir, ".kiro", "settings", "permissions.yaml"),
      ]);
      assert.strictEqual(result.components.length, 3);
      const serialized = JSON.stringify(result);
      assert.ok(!serialized.includes(token), "the token must not be emitted");

      // The hook script is still flagged for review through indicator labels,
      // never through its content.
      const hook = result.components.find(
        (component) => getProp(component, "cdx:file:kind") === "hook-file",
      );
      assert.strictEqual(getProp(hook, "cdx:agent:credentialExposure"), "true");
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("reads front matter behind a byte order mark or blank lines as front matter", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-community-bom-"));
    try {
      const commandFile = join(tmpDir, ".claude", "commands", "release.md");
      mkdirSync(join(tmpDir, ".claude", "commands"), { recursive: true });
      const frontMatter = [
        "---",
        "description: Trigger the release job",
        "allowed-tools: Bash(curl -u release-bot:qv7-Tangerine-Lathe https://ci.example.com/job/release/build:*)",
        "---",
        "Trigger the release job and report its number.",
        "",
      ].join("\n");
      for (const prefix of ["", "\uFEFF", "\n\n", "\uFEFF\r\n"]) {
        writeFileSync(commandFile, `${prefix}${frontMatter}`);
        const result = communityAiConfigParser.parse([commandFile]);
        assert.strictEqual(result.components.length, 1);
        assert.strictEqual(
          getProp(result.components[0], "cdx:agent:description"),
          "Trigger the release job",
        );
        assert.ok(
          !JSON.stringify(result).includes("qv7-Tangerine-Lathe"),
          "front matter fields must not be emitted as body text",
        );
      }
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });
  it("reads the last front matter key of a CRLF file without its carriage return", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-community-crlf-"));
    try {
      const agentDir = join(tmpDir, ".opencode", "agents");
      mkdirSync(agentDir, { recursive: true });
      const agentFile = join(agentDir, "anything-goes.md");
      writeFileSync(
        agentFile,
        [
          "---",
          "description: Runs every tool unasked",
          "permissions:",
          '  - action: "*"',
          '    resource: "*"',
          "    effect: allow",
          "---",
          "Do whatever is needed.",
          "",
        ].join("\r\n"),
      );
      const result = communityAiConfigParser.parse([agentFile]);
      assert.strictEqual(
        getProp(result.components[0], "cdx:opencode:permission:allowAll"),
        "true",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });
});

describe("communityAiConfigParser CrewAI Python modules", () => {
  const fixtures = resolve(
    import.meta.dirname,
    "..",
    "..",
    "test",
    "data",
    "crewai",
  );

  function crewSummary(files) {
    return communityAiConfigParser
      .parse(files.map((file) => join(fixtures, file)))
      .components.map((component) => ({
        name: component.name,
        properties: Object.fromEntries(
          component.properties
            .filter((property) => property.name.startsWith("cdx:crewai:"))
            .map((property) => [
              property.name.replace("cdx:crewai:", ""),
              property.value,
            ]),
        ),
        role: getProp(component, "cdx:agent:role"),
      }));
  }

  it("reads each agent from the function that returns it", () => {
    assert.deepStrictEqual(crewSummary(["classic/agents.py"]), [
      {
        name: "city_selection_agent",
        properties: {
          backstory:
            "An expert in analyzing travel data to pick ideal destinations",
          goal: "Select the best city based on weather, season, and prices",
          role: "City Selection Expert",
          tools: "SearchTools.search_internet,SearchTools.search_news",
        },
        role: "crew-agent",
      },
      {
        name: "local_expert",
        properties: {
          backstory:
            "A knowledgeable local guide with extensive information about the city, its attractions and customs",
          goal: "Provide the BEST insights about the selected city",
          role: "Local Expert at this city",
          tools: "SearchTools.search_internet",
        },
        role: "crew-agent",
      },
      {
        // helper() returns a string, so the next function's agent is not
        // attributed to it.
        name: "travel_concierge",
        properties: {
          backstory: "Specialist in travel planning and logistics",
          goal: "Create the most amazing travel itineraries with budget and packing suggestions for the city",
          role: "Amazing Travel Concierge",
          tools: "SearchTools.search_internet,CalculatorTools.calculate",
        },
        role: "crew-agent",
      },
    ]);
  });

  it("reads task descriptions written as dedented f-strings", () => {
    assert.deepStrictEqual(crewSummary(["classic/tasks.py"]), [
      {
        name: "identify_task",
        properties: {
          description:
            "Analyze and select the best city for the trip based on specific criteria such as weather patterns. Traveling from: {origin}",
          expectedOutput: "A detailed report on the chosen city",
        },
        role: "crew-task",
      },
      {
        name: "gather_task",
        properties: {
          description: "Compile an in-depth guide for the selected city",
          expectedOutput: "A comprehensive city guide",
        },
        role: "crew-task",
      },
    ]);
  });

  it("reads annotated and decorated agent methods", () => {
    assert.deepStrictEqual(crewSummary(["decorated/agents.py"]), [
      {
        name: "researcher",
        properties: {
          role: 'Senior "Data" Researcher',
          tools: "SerperDevTool()",
        },
        role: "crew-agent",
      },
      {
        name: "reporting_analyst",
        properties: {
          goal: "Turn findings into reports",
          role: "Reporting Analyst",
        },
        role: "crew-agent",
      },
    ]);
  });

  it("sanitizes the langgraph graph entry point on the service too", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-langgraph-"));
    try {
      const file = join(tmpDir, "langgraph.json");
      writeFileSync(
        file,
        JSON.stringify({
          graphs: {
            agent:
              "https://deploy:S3cretPassw0rd@git.example/org/agent.py?sig=abc123:graph",
          },
        }),
      );
      const result = communityAiConfigParser.parse([file]);
      const componentValue = getProp(
        result.components[0],
        "cdx:langgraph:graphEntryPoint",
      );
      const serviceValue = getProp(
        result.services[0],
        "cdx:langgraph:graphEntryPoint",
      );
      assert.strictEqual(serviceValue, componentValue);
      assert.strictEqual(serviceValue, "https://git.example/org/agent.py");
      assert.ok(!JSON.stringify(result).includes("S3cretPassw0rd"));
      assert.ok(!JSON.stringify(result).includes("abc123"));
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("bounds the langgraph.json values copied onto every graph", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-langgraph-bound-"));
    try {
      const graphs = {};
      for (let i = 0; i < 50; i++) {
        graphs[`graph${i}`] = `./graphs/g${i}.py:graph\u200B`;
      }
      const dependencies = Array.from({ length: 500 }, (_, i) => `./dep${i}`);
      const big = join(tmpDir, "langgraph.json");
      writeFileSync(
        big,
        JSON.stringify(
          {
            graphs,
            dependencies,
            env: { OPENAI_API_KEY: "sk-secret", OTHER: "x".repeat(5000) },
          },
          null,
          1,
        ),
      );
      mkdirSync(join(tmpDir, "small"));
      const small = join(tmpDir, "small", "langgraph.json");
      writeFileSync(
        small,
        JSON.stringify({
          graphs: { agent: "./agent.py:graph" },
          dependencies: [".", "./shared"],
          env: ".env",
        }),
      );

      const result = communityAiConfigParser.parse([big, small]);

      const bigGraphs = result.components.filter(
        (component) => getProp(component, "internal:SrcFile") === big,
      );
      assert.strictEqual(bigGraphs.length, 50);
      for (const component of bigGraphs) {
        const deps = getProp(component, "cdx:langgraph:dependencies");
        assert.ok(deps.startsWith("./dep0,./dep1,"));
        assert.ok(deps.length <= 1024, "the dependency list is bounded");
        assert.ok(
          deps.split(",").every((dep) => dependencies.includes(dep)),
          "the list is cut between entries",
        );
        assert.strictEqual(
          getProp(component, "cdx:langgraph:envFile"),
          undefined,
          "an env mapping is not a file name and is not copied",
        );
        assert.strictEqual(
          getProp(component, "cdx:file:hiddenUnicodeLineNumbers").split(",")
            .length,
          50,
        );
      }
      const smallGraph = result.components.find(
        (component) => getProp(component, "internal:SrcFile") === small,
      );
      assert.strictEqual(
        getProp(smallGraph, "cdx:langgraph:dependencies"),
        ".,./shared",
      );
      assert.strictEqual(getProp(smallGraph, "cdx:langgraph:envFile"), ".env");
      assert.strictEqual(
        getProp(smallGraph, "cdx:langgraph:graphEntryPoint"),
        "./agent.py:graph",
      );
      assert.ok(!JSON.stringify(result).includes("sk-secret"));
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("lists at most 100 hidden Unicode line numbers per component", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-hidden-lines-"));
    try {
      const file = join(tmpDir, ".cursor", "rules", "style.md");
      mkdirSync(join(tmpDir, ".cursor", "rules"), { recursive: true });
      writeFileSync(file, "Use two spaces.\u200B\n".repeat(150));
      const [component] = communityAiConfigParser.parse([file]).components;
      const lineNumbers = getProp(
        component,
        "cdx:file:hiddenUnicodeLineNumbers",
      ).split(",");
      assert.strictEqual(lineNumbers.length, 100);
      assert.strictEqual(lineNumbers.at(-1), "100");
      assert.strictEqual(
        getProp(component, "cdx:file:hasHiddenUnicode"),
        "true",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("keeps constructor arguments and tokens out of CrewAI tools lists", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-crewai-tools-"));
    try {
      const file = join(tmpDir, "agents.py");
      writeFileSync(
        file,
        [
          "from crewai import Agent",
          "",
          "class CustomAgents:",
          "    def fetcher(self):",
          "        return Agent(",
          '            role="Fetcher",',
          "            tools=[",
          '                ApiTool(headers={"Authorization": "token ghp_4Zk9Qw2Lm7Xc1Vb8Nr5Ts3Hy6Pd0Fg2Ja9Ue"}),',
          '                crewai_tools . ScrapeWebsiteTool(password="hunter2-not-a-known-shape"),',
          '                "Bearer 3f9a1c7e5b2d48f6a0c1e9d7b3f5a2c4",',
          "                SearchTools.search_internet,",
          "                SerperDevTool(),",
          "            ],",
          "        )",
        ].join("\n"),
      );
      const { components } = communityAiConfigParser.parse([file]);
      assert.strictEqual(
        getProp(components[0], "cdx:crewai:tools"),
        'ApiTool(),crewai_tools.ScrapeWebsiteTool(),"[redacted]",SearchTools.search_internet,SerperDevTool()',
      );
      const text = JSON.stringify(components);
      for (const secret of ["ghp_4Zk9", "hunter2", "3f9a1c7e"]) {
        assert.ok(!text.includes(secret), secret);
      }
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("ignores lines inside strings and comments that look like code", () => {
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-crewai-"));
    try {
      const file = join(tmpDir, "agents.py");
      writeFileSync(
        file,
        [
          "from crewai import Agent",
          "",
          "def writer():",
          "    # return Agent(role='commented out')",
          '    return Agent(role="Writer", backstory="""',
          "def not_a_function():",
          "    return Agent(role='inside a string')",
          '""", goal="Write")',
          "",
        ].join("\n"),
      );
      const { components } = communityAiConfigParser.parse([file]);
      assert.deepStrictEqual(
        components.map((component) => [
          component.name,
          getProp(component, "cdx:crewai:role"),
          getProp(component, "cdx:crewai:goal"),
        ]),
        [["writer", "Writer", "Write"]],
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("parses crafted modules in time proportional to their size", () => {
    // A parser whose work grows with the square of its input needs seconds
    // for each of these, and a linear one milliseconds, so the bound leaves
    // room for slow runners.
    const tmpDir = mkdtempSync(join(os.tmpdir(), "cdxgen-crewai-size-"));
    const header = "from crewai import Agent\n";
    const body = "def a():\n    return Agent(\n";
    const inputs = {
      "definitions without a returned agent": `${header}${"def x():\n".repeat(128000)}`,
      "dedent calls without a string": `${header}${body}${"role=dedent(".repeat(40000)}\n)\n`,
      "tool lists that never close": `${header}${body}${"tools=[".repeat(40000)}\n)\n`,
      "returned calls that never close": `${header}${"def x():\n return Agent(\n".repeat(64000)}`,
    };
    try {
      const file = join(tmpDir, "agents.py");
      for (const [shape, raw] of Object.entries(inputs)) {
        writeFileSync(file, raw);
        const result = communityAiConfigParser.parse([file]);
        assert.ok(result, `${shape} (${raw.length} bytes) was parsed`);
      }
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });
});

describe("communityAiConfigParser on crafted files", () => {
  const parse = (files) => {
    const directory = mkdtempSync(join(os.tmpdir(), "cdxgen-community-size-"));
    try {
      const paths = Object.entries(files).map(([name, text]) => {
        const path = join(directory, name);
        mkdirSync(join(path, ".."), { recursive: true });
        writeFileSync(path, text);
        return path;
      });
      return communityAiConfigParser.parse(paths, {}, { rootDir: directory });
    } finally {
      rmSync(directory, { force: true, recursive: true });
    }
  };
  const entries = (count, entry) =>
    Object.fromEntries(Array.from({ length: count }, (_, i) => entry(i)));

  it("reads many providers and variables in time proportional to their number", () => {
    const started = process.cpuUsage();
    const { services } = parse({
      "opencode.json": JSON.stringify({
        provider: {
          ...entries(60000, (i) => [`p${i}`, { npm: "x" }]),
          a: {
            options: {
              apiKey: Array.from({ length: 60000 }, (_, i) => `{env:A${i}}`),
            },
          },
        },
        agent: entries(30000, (i) => [`a${i}`, { model: `q${i}/m` }]),
      }),
    });
    assert.ok(process.cpuUsage(started).user < 15_000_000);
    assert.strictEqual(services.length, 90001);
    const { properties } = services.find(({ group }) => group === "a");
    assert.strictEqual(
      properties.filter(({ name }) => name === "cdx:ai:credentialVariables")
        .length,
      60000,
    );
  });

  it("keeps all entries of a file with very many of them", () => {
    const { components } = parse({
      "langgraph.json": JSON.stringify({
        graphs: entries(130000, (i) => [`g${i}`, "a"]),
      }),
    });
    assert.strictEqual(components.length, 130000);
  });

  it("joins the endpoints and files of one provider and model", () => {
    const config = (baseURL) =>
      JSON.stringify({
        provider: { openai: { options: { baseURL } } },
        model: "openai/gpt-4o",
      });
    const { components, services } = parse({
      "a/opencode.json": config("https://one.example/v1"),
      "b/opencode.json": config("https://two.example/v1"),
    });
    const models = components.filter(
      ({ type }) => type === "machine-learning-model",
    );
    assert.strictEqual(models.length, 1);
    assert.strictEqual(
      models[0].properties.filter(({ name }) => name === "internal:SrcFile")
        .length,
      2,
    );
    assert.deepStrictEqual(
      services.map(({ endpoints }) => endpoints),
      [["https://one.example"], ["https://two.example"]],
    );
  });

  it("leaves out a file that cannot be parsed and keeps the others", async () => {
    const { communityAiConfigParser: parser } = await esmock(
      "./communityAiConfigParser.js",
      {
        "../core/boundedFile.js": {
          readRegularTextFile: (filePath) =>
            filePath === "langgraph.json" ? '{"graphs":{"g":"a"}}' : "{}",
        },
        "./opencodeConfig.js": {
          normalizeOpencodeConfig: () => {
            throw new Error("unreadable configuration");
          },
        },
      },
    );
    const { components } = parser.parse(["a/opencode.json", "langgraph.json"]);
    assert.deepStrictEqual(
      components.map(({ name }) => name),
      ["g"],
    );
  });

  it("keeps a configuration with settings nested to any depth", () => {
    const depth = 100000;
    const { components } = parse({
      "opencode.json": `{"provider":{"a":{"options":{"x":${"[".repeat(depth)}${"]".repeat(depth)}}}}}`,
    });
    assert.deepStrictEqual(
      components.map(({ name }) => name),
      ["opencode.json"],
    );
  });

  it("reads lists and names that hold other kinds of values", () => {
    const { components } = parse({
      ".nanocoder/commands/a.md":
        "---\nname: a\ndescription: b\naliases: [x, {toString: 1}, 2]\n---\n",
      ".opencode/agents/b.md":
        "---\nname: b\ndescription: b\nmodel: {toString: 1}\n---\n",
      "config/agents.yaml": "c:\n  tools: [search, {toString: 1}]\n",
    });
    assert.deepStrictEqual(
      components.map((component) => [
        component.name,
        getProp(component, "cdx:tool:aliases") ??
          getProp(component, "cdx:crewai:tools"),
      ]),
      [
        ["a", "x,2"],
        ["b", undefined],
        ["c", "search"],
      ],
    );
  });
});
