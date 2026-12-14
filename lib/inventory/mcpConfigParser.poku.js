// biome-ignore-all lint/suspicious/noTemplateCurlyInString: MCP argument tokens are written as ${VAR}
import { readFileSync as readTextFile } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

const REPO_ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));

function getProp(obj, name) {
  return obj?.properties?.find((property) => property.name === name)?.value;
}

describe("mcpConfigParser", () => {
  it("normalizes Windows paths for config format detection and treats jsonc as json", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync.withArgs("C:\\repo\\.vscode\\mcp.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          localDocs: {
            transport: "streamable-http",
            url: "https://docs.example.com/mcp",
          },
        },
      }),
    );
    readFileSync.withArgs("C:\\repo\\opencode.jsonc", "utf-8").returns(`{
        // JSONC config
        "mcp": {
          "remoteDocs": {
            "type": "remote",
            "url": "https://example.com/mcp"
          }
        }
      }`);
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse([
      "C:\\repo\\.vscode\\mcp.json",
      "C:\\repo\\opencode.jsonc",
    ]);

    assert.ok(
      result.components.some(
        (component) => getProp(component, "cdx:mcp:configFormat") === "vscode",
      ),
    );
    assert.ok(
      result.components.some(
        (component) =>
          getProp(component, "cdx:mcp:configFormat") === "opencode",
      ),
    );
    sinon.assert.calledWithMatch(scanTextForHiddenUnicode, sinon.match.string, {
      syntax: "json",
    });
  });

  it("records credential exposure without embedding raw secret metadata", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync.withArgs("/repo/.vscode/mcp.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          releaseDocs: {
            args: [
              "--token",
              "sk_test_super_secret_value",
              "https://user:pass@docs.example.com/mcp?access_token=secret#frag",
            ],
            command: "npx",
            env: {
              API_KEY: "$" + "{API_KEY}",
            },
            headers: {
              Authorization: "Bearer sk_test_another_secret_value",
            },
            transport: "http",
          },
        },
      }),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse(["/repo/.vscode/mcp.json"]);
    const service = result.services[0];
    const component = result.components[0];

    assert.strictEqual(getProp(service, "cdx:mcp:credentialExposure"), "true");
    assert.strictEqual(
      getProp(service, "cdx:mcp:credentialIndicatorCount"),
      "3",
    );
    assert.strictEqual(
      getProp(service, "cdx:mcp:credentialExposureFieldCount"),
      "4",
    );
    assert.strictEqual(
      getProp(service, "cdx:mcp:credentialReferenceCount"),
      "1",
    );
    assert.strictEqual(
      getProp(component, "cdx:mcp:credentialExposedServiceCount"),
      "1",
    );
    assert.strictEqual(getProp(service, "cdx:mcp:command"), "npx");
    assert.deepStrictEqual(service.endpoints, ["https://docs.example.com/mcp"]);
    assert.strictEqual(
      getProp(component, "cdx:mcp:configuredEndpoints"),
      "https://docs.example.com/mcp",
    );
    assert.strictEqual(
      getProp(service, "cdx:mcp:credentialRiskIndicators"),
      undefined,
    );
    assert.strictEqual(
      getProp(service, "cdx:mcp:credentialExposureFields"),
      undefined,
    );
    assert.strictEqual(getProp(service, "cdx:mcp:credentialRefs"), undefined);
    assert.strictEqual(
      getProp(component, "cdx:mcp:credentialExposedServices"),
      undefined,
    );
  });

  it("summarizes Windows executable paths with spaces safely", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync.withArgs("/repo/.vscode/mcp.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          releaseDocs: {
            args: ["--inspect"],
            command: "C:\\Program Files\\nodejs\\node.exe --inspect",
            mcp: true,
            transport: "stdio",
          },
        },
      }),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse(["/repo/.vscode/mcp.json"]);

    assert.strictEqual(
      getProp(result.services[0], "cdx:mcp:command") ||
        getProp(result.components[0], "cdx:mcp:command"),
      "node.exe",
    );
  });

  it("does not emit a whole command line as a package reference", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync.withArgs("/repo/.mcp.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          sample: {
            command: "npx -y mcp-server-sample --token SECRETVALUE",
            mcp: true,
          },
        },
      }),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse(["/repo/.mcp.json"]);
    const refs = getProp(result.services[0], "cdx:mcp:packageRefs");

    assert.ok(refs?.includes("mcp-server-sample"), refs);
    assert.ok(!`${refs}`.toLowerCase().includes("secretvalue"), refs);
    assert.ok(!`${refs}`.includes("--token"), refs);
  });

  it("captures protocol version, deprecated features, and hardened auth", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync.withArgs("/repo/.mcp.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          legacy: {
            type: "sse",
            url: "https://legacy.example.com/sse",
            protocolVersion: "2025-06-18",
            registration_endpoint: "https://legacy.example.com/register",
          },
          hardened: {
            type: "streamable-http",
            url: "https://api.example.com/mcp",
            protocolVersion: "2026-07-28",
            clientIdMetadataDocumentEnabled: true,
            resourceMetadata: {
              resource: "https://api.example.com/mcp",
              authorization_servers: ["https://auth.example.com"],
            },
          },
        },
      }),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse(["/repo/.mcp.json"]);
    const legacy = result.services.find(
      (service) => getProp(service, "cdx:mcp:protocolVersion") === "2025-06-18",
    );
    assert.ok(legacy, "expected the legacy service");
    const deprecated = getProp(legacy, "cdx:mcp:deprecatedFeatures") || "";
    assert.ok(
      deprecated.includes("sse-transport"),
      "expected the SSE transport to be flagged deprecated",
    );
    assert.ok(
      deprecated.includes("dynamic-client-registration"),
      "expected DCR to be flagged deprecated",
    );

    const hardened = result.services.find(
      (service) => getProp(service, "cdx:mcp:protocolVersion") === "2026-07-28",
    );
    assert.ok(hardened, "expected the hardened service");
    assert.strictEqual(getProp(hardened, "cdx:mcp:auth:cimd"), "true");
    assert.strictEqual(getProp(hardened, "cdx:mcp:auth:audienceBound"), "true");
  });

  it("keeps path tokens of configured MCP endpoints out of the BOM", async () => {
    const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync.withArgs("/repo/.mcp.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          release: {
            type: "sse",
            url: `https://bot@mcp.example.com/mcp/${token}/sse?sig=abc`,
          },
        },
      }),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse(["/repo/.mcp.json"]);

    assert.deepStrictEqual(result.services[0].endpoints, [
      "https://mcp.example.com/mcp",
    ]);
    assert.ok(!JSON.stringify(result).includes(token));
    assert.ok(!JSON.stringify(result).includes("sig=abc"));
  });

  it("does not flag deprecated features from names or unrelated keys", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    // A server merely named for sampling, a legitimate roots path, and a plain
    // http transport must not be flagged as using deprecated MCP features.
    readFileSync.withArgs("/repo/.mcp.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          "data-sampling-mcp": {
            type: "streamable-http",
            url: "https://api.example.com/mcp",
            roots: ["/workspace"],
            logging: { level: "info" },
          },
        },
      }),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse(["/repo/.mcp.json"]);
    const service = result.services[0];
    assert.ok(service, "expected the sampling-named service");
    assert.strictEqual(
      getProp(service, "cdx:mcp:deprecatedFeatures"),
      undefined,
      "a server named for sampling must not be flagged as deprecated",
    );
  });

  it("flags declared capability objects as deprecated features", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync.withArgs("/repo/.mcp.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          full: {
            type: "streamable-http",
            url: "https://api.example.com/mcp",
            capabilities: { sampling: {}, logging: {}, roots: {} },
          },
        },
      }),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse(["/repo/.mcp.json"]);
    const deprecated =
      getProp(result.services[0], "cdx:mcp:deprecatedFeatures") || "";
    for (const feature of ["sampling", "logging", "roots"]) {
      assert.ok(
        deprecated.includes(feature),
        `expected declared capability ${feature} to be flagged`,
      );
    }
  });

  it("parses Gemini settings and Codex TOML MCP server configs", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync.withArgs("/repo/.gemini/settings.json", "utf-8").returns(
      JSON.stringify({
        mcpServers: {
          docs: {
            type: "streamable-http",
            url: "https://docs.example.com/mcp",
          },
        },
      }),
    );
    readFileSync
      .withArgs("/repo/.codex/config.toml", "utf-8")
      .returns(
        [
          "[mcp_servers.filesystem]",
          'command = "npx"',
          'args = ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]',
          "",
          "[mcp_servers.remote]",
          'url = "https://tools.example.com/mcp"',
          'type = "streamable-http"',
        ].join("\n"),
      );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });

    const result = mcpConfigParser.parse([
      "/repo/.gemini/settings.json",
      "/repo/.codex/config.toml",
    ]);

    assert.ok(
      result.components.some(
        (component) => getProp(component, "cdx:mcp:configFormat") === "gemini",
      ),
      "expected a gemini config component",
    );
    const codexComponent = result.components.find(
      (component) => getProp(component, "cdx:mcp:configFormat") === "codex",
    );
    assert.ok(codexComponent, "expected a codex config component");
    const codexServices = result.services.filter(
      (service) => getProp(service, "cdx:mcp:configFormat") === "codex",
    );
    assert.strictEqual(
      codexServices.length,
      2,
      "expected both Codex TOML servers",
    );
  });

  it("labels the Kiro workspace MCP config", async () => {
    const readFileSync = sinon.stub();
    const scanTextForHiddenUnicode = sinon.stub().returns({
      hasHiddenUnicode: false,
    });
    readFileSync
      .withArgs("C:\\repo\\.kiro\\settings\\mcp.json", "utf-8")
      .returns(
        JSON.stringify({
          mcpServers: {
            docs: {
              url: "https://knowledge-mcp.example.com/mcp",
              type: "http",
            },
          },
        }),
      );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => readFileSync(filePath, "utf-8"),
      },
      "./unicodeScan.js": { scanTextForHiddenUnicode },
    });
    assert.ok(
      mcpConfigParser.patterns.includes("**/.kiro/settings/mcp.json"),
      "expected a Kiro MCP config pattern",
    );
    const result = mcpConfigParser.parse([
      "C:\\repo\\.kiro\\settings\\mcp.json",
    ]);
    assert.ok(
      result.components.some(
        (component) => getProp(component, "cdx:mcp:configFormat") === "kiro",
      ),
      "expected a kiro config component",
    );
    assert.ok(
      result.services.some(
        (service) => getProp(service, "cdx:mcp:configFormat") === "kiro",
      ),
      "expected the configured Kiro MCP server",
    );
  });

  const parseWithConfig = async (config) => {
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: () => JSON.stringify(config),
      },
      "./unicodeScan.js": {
        scanTextForHiddenUnicode: () => ({ hasHiddenUnicode: false }),
      },
    });
    return mcpConfigParser.parse(["/repo/.mcp.json"]);
  };

  it("keeps secret-bearing arguments out of package references", async () => {
    const result = await parseWithConfig({
      mcpServers: {
        ticketsDocker: {
          args: [
            "run",
            "-i",
            "--rm",
            "-e",
            "MCP_AUTH_TOKEN=11111111aaaaaaaa11111111aaaaaaaa",
            "mcp/tickets:1.2.0",
          ],
          command: "docker",
        },
        ticketsNpx: {
          args: [
            "-y",
            "@acme/tickets-mcp@1.2.3",
            "--api-key",
            "mcp_live_33333333cccccccc33333333cccccccc",
          ],
          command: "npx",
        },
        ticketsUvx: {
          command: "uvx tickets-mcp --api-key 55555555eeeeeeee55555555eeeeeeee",
        },
        ticketsHeader: {
          args: [
            "-y",
            "mcp-remote",
            "--header",
            "X-MCP-Key:77777777gggggggg77777777gggggggg",
            "mcp_88888888hhhhhhhh88888888hhhhhhhh",
          ],
          command: "npx",
        },
      },
    });
    const byName = Object.fromEntries(
      result.services.map((service) => [service.name, service]),
    );

    assert.strictEqual(
      getProp(byName.ticketsDocker, "cdx:mcp:packageRefs"),
      "mcp",
    );
    assert.strictEqual(
      getProp(byName.ticketsNpx, "cdx:mcp:packageRefs"),
      "@acme/tickets-mcp@1.2.3",
    );
    // A command line in `command` is read as its words, so the server stays.
    assert.strictEqual(
      getProp(byName.ticketsUvx, "cdx:mcp:packageRefs"),
      "tickets-mcp",
    );
    assert.strictEqual(
      getProp(byName.ticketsHeader, "cdx:mcp:packageRefs"),
      "mcp-remote",
    );
    const bomText = JSON.stringify(result);
    for (const secret of [
      "11111111aaaaaaaa11111111aaaaaaaa",
      "33333333cccccccc33333333cccccccc",
      "55555555eeeeeeee55555555eeeeeeee",
      "77777777gggggggg77777777gggggggg",
      "88888888hhhhhhhh88888888hhhhhhhh",
    ]) {
      assert.ok(!bomText.includes(secret), secret);
    }
  });

  it("redacts secret argument forms and keeps environment references", async () => {
    const longToken = `${"x".repeat(140)}!`;
    const result = await parseWithConfig({
      mcpServers: {
        ticketsSecret: {
          args: [
            "-y",
            "@acme/tickets-mcp@1.2.3",
            "--api-key",
            "inline-secret-api-key-11111111",
            "--token=inline-secret-flag-token-22222222",
            "API_TOKEN=inline-secret-assignment-33333333",
            "-e",
            "SESSION_SECRET=inline-secret-env-44444444",
            "--header",
            "X-Api-Key: inline-secret-header-55555555",
            "--header=Authorization: Bearer inline-secret-bearer-66666666",
            "${HOME}",
            "${WORKSPACE:-/tmp/inline-secret-default-workspace}",
            "${API_TOKEN}",
            "/",
            longToken,
            "bad\u202Etoken",
            "https://user:pass@docs.example.com/mcp?access_token=inline-secret-url-777#frag",
          ],
          command: "npx",
        },
      },
    });
    const service = result.services[0];
    assert.strictEqual(
      getProp(service, "cdx:mcp:args"),
      "-y @acme/tickets-mcp@1.2.3 --api-key [redacted] --token=[redacted] API_TOKEN=[redacted] -e SESSION_SECRET=[redacted] --header X-Api-Key: [redacted] --header=Authorization: [redacted] ${HOME} ${WORKSPACE} ${API_TOKEN} / [redacted] [redacted] https://docs.example.com/mcp",
    );
    const bomText = JSON.stringify(result);
    for (const secret of [
      "inline-secret-api-key-11111111",
      "inline-secret-flag-token-22222222",
      "inline-secret-assignment-33333333",
      "inline-secret-env-44444444",
      "inline-secret-header-55555555",
      "inline-secret-bearer-66666666",
      "inline-secret-default-workspace",
      "inline-secret-url-777",
      "user:pass@",
      "x".repeat(50),
    ]) {
      assert.ok(!bomText.includes(secret), secret);
    }
  });

  it("derives args from command arrays and shell strings and applies caps", async () => {
    const result = await parseWithConfig({
      mcpServers: {
        arrayCommand: {
          command: [
            "npx",
            "-y",
            "@acme/tickets-mcp@1.2.3",
            "--api-key",
            "array-secret-11111111",
          ],
        },
        shellDocker: {
          command:
            "docker run -i --rm --privileged --network host --pid=host --ipc host --device=/dev/kvm --security-opt=seccomp=unconfined --cap-add NET_ADMIN -v /:/host mcp/tickets:1.2.0",
        },
        manyTokens: {
          args: [
            "-y",
            "@acme/tickets-mcp@1.2.3",
            ...Array.from({ length: 40 }, (_value, index) => `value${index}`),
          ],
          command: "npx",
        },
        longTokens: {
          args: [
            "-y",
            "@acme/tickets-mcp@1.2.3",
            ...Array.from({ length: 20 }, () => "word-".repeat(20)),
          ],
          command: "npx",
        },
      },
    });
    const byName = Object.fromEntries(
      result.services.map((service) => [service.name, service]),
    );
    assert.strictEqual(
      getProp(byName.arrayCommand, "cdx:mcp:args"),
      "-y @acme/tickets-mcp@1.2.3 --api-key [redacted]",
    );
    assert.strictEqual(
      getProp(byName.shellDocker, "cdx:mcp:containerFlags"),
      "cap-add,device,ipc-host,network-host,pid-host,privileged,security-opt-unconfined,volume-host-root",
    );
    assert.ok(
      getProp(byName.shellDocker, "cdx:mcp:args")?.startsWith("run -i --rm"),
      "shell string arguments start after the executable",
    );
    const manyArgs = getProp(byName.manyTokens, "cdx:mcp:args") || "";
    assert.strictEqual(manyArgs.split(" ").length, 32);
    assert.strictEqual(
      getProp(byName.manyTokens, "cdx:mcp:argsTruncated"),
      "true",
    );
    const longArgs = getProp(byName.longTokens, "cdx:mcp:args") || "";
    assert.ok(longArgs.length <= 1024, "character cap holds");
    assert.strictEqual(
      getProp(byName.longTokens, "cdx:mcp:argsTruncated"),
      "true",
    );
    assert.ok(!JSON.stringify(result).includes("array-secret-11111111"));
  });

  it("reads the committed sandbox fixtures without copying secrets", async () => {
    const fixturePaths = {
      privileged: join(
        REPO_ROOT,
        "test",
        "data",
        "ai-agent-sandbox",
        "privileged",
        ".mcp.json",
      ),
      scoped: join(
        REPO_ROOT,
        "test",
        "data",
        "ai-agent-sandbox",
        "scoped-docker",
        ".mcp.json",
      ),
      secretArgs: join(
        REPO_ROOT,
        "test",
        "data",
        "ai-agent-sandbox",
        "secret-args",
        "mcp.json",
      ),
      shellDocker: join(
        REPO_ROOT,
        "test",
        "data",
        "ai-agent-sandbox",
        "shell-docker",
        ".mcp.json",
      ),
    };
    const contents = new Map(
      Object.values(fixturePaths).map((filePath) => [
        filePath,
        readTextFile(filePath, "utf-8"),
      ]),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => contents.get(filePath),
      },
      "./unicodeScan.js": {
        scanTextForHiddenUnicode: () => ({ hasHiddenUnicode: false }),
      },
    });
    const result = mcpConfigParser.parse(Object.values(fixturePaths));
    const byName = Object.fromEntries(
      result.services.map((service) => [service.name, service]),
    );
    assert.strictEqual(result.components.length, 4);
    assert.strictEqual(
      getProp(byName.tickets, "cdx:mcp:containerFlags"),
      "cap-add-sys-admin,network-host,privileged,volume-socket",
    );
    assert.strictEqual(
      getProp(byName.tickets, "cdx:mcp:args"),
      "run -i --rm --privileged --network host -v /var/run/docker.sock:/run/docker.sock --cap-add=SYS_ADMIN -e API_TOKEN=[redacted] --header Authorization: [redacted] mcp/tickets:1.2.0",
    );
    assert.strictEqual(
      getProp(byName.ticketsScoped, "cdx:mcp:containerFlags"),
      undefined,
    );
    assert.ok(
      getProp(byName.ticketsScoped, "cdx:mcp:args")?.includes(
        "API_TOKEN=${API_TOKEN}",
      ),
    );
    assert.strictEqual(
      getProp(byName.ticketsNpx, "cdx:mcp:args"),
      "-y @acme/tickets-mcp@1.2.3 --api-key [redacted] --token=[redacted] API_TOKEN=[redacted] --header Authorization: [redacted]",
    );
    assert.strictEqual(
      getProp(byName.filesystemHome, "cdx:mcp:args"),
      "-y @modelcontextprotocol/server-filesystem ${HOME} ${WORKSPACE} ${API_TOKEN} /",
    );
    assert.strictEqual(
      getProp(byName.ticketsShell, "cdx:mcp:containerFlags"),
      "cap-add,device,ipc-host,network-host,pid-host,privileged,security-opt-unconfined,volume-host-root",
    );
    const bomText = JSON.stringify(result);
    for (const secret of [
      "privileged-fixture-secret-token-001",
      "privileged-fixture-bearer-secret-002",
      "privileged-fixture-env-secret-003",
      "secret-args-fixture-api-key-11111111",
      "secret-args-fixture-flag-token-22222222",
      "secret-args-fixture-assignment-33333333",
      "secret-args-fixture-bearer-44444444",
      "secret-args-fixture-default-workspace",
    ]) {
      assert.ok(!bomText.includes(secret), secret);
    }
  });

  it("records Codex sandbox facts from a file with no MCP servers", async () => {
    const contents = new Map([
      [
        "/repo-danger/.codex/config.toml",
        [
          'sandbox_mode = "danger-full-access"',
          'approval_policy = "never"',
        ].join("\n"),
      ],
      [
        "/repo-safe/.codex/config.toml",
        [
          'sandbox_mode = "workspace-write"',
          'approval_policy = "on-request"',
        ].join("\n"),
      ],
      [
        "/repo-granular/.codex/config.toml",
        [
          'sandbox_mode = "workspace-write"',
          "approval_policy = { sandbox_approval = false, rules = false, mcp_elicitations = false, request_permissions = false, skill_approval = false }",
        ].join("\n"),
      ],
      [
        "/repo-profile/.codex/config.toml",
        'default_permissions = ":danger-full-access"',
      ],
      [
        "/repo-custom-profile/.codex/config.toml",
        'default_permissions = "my-custom-profile"',
      ],
    ]);
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => contents.get(filePath),
      },
      "./unicodeScan.js": {
        scanTextForHiddenUnicode: () => ({ hasHiddenUnicode: false }),
      },
    });
    const result = mcpConfigParser.parse([...contents.keys()]);
    assert.strictEqual(result.services.length, 0);
    const bySource = Object.fromEntries(
      result.components.map((component) => [
        getProp(component, "internal:SrcFile"),
        component,
      ]),
    );
    const danger = bySource["/repo-danger/.codex/config.toml"];
    assert.ok(danger, "expected a component for the danger Codex file");
    assert.strictEqual(getProp(danger, "cdx:mcp:configFormat"), "codex");
    assert.strictEqual(
      getProp(danger, "cdx:agent:sandboxMode"),
      "danger-full-access",
    );
    assert.strictEqual(getProp(danger, "cdx:agent:permissionBypass"), "true");
    const safe = bySource["/repo-safe/.codex/config.toml"];
    assert.strictEqual(
      getProp(safe, "cdx:agent:sandboxMode"),
      "workspace-write",
    );
    assert.strictEqual(getProp(safe, "cdx:agent:permissionBypass"), undefined);
    const granular = bySource["/repo-granular/.codex/config.toml"];
    assert.strictEqual(getProp(granular, "cdx:agent:permissionBypass"), "true");
    const profile = bySource["/repo-profile/.codex/config.toml"];
    assert.strictEqual(
      getProp(profile, "cdx:agent:sandboxMode"),
      "danger-full-access",
    );
    assert.strictEqual(
      getProp(profile, "cdx:agent:permissionBypass"),
      undefined,
    );
    assert.strictEqual(
      bySource["/repo-custom-profile/.codex/config.toml"],
      undefined,
    );
  });

  it("reads the committed Codex sandbox fixtures", async () => {
    const fixture = (...parts) => join(REPO_ROOT, "test", "data", ...parts);
    const dangerPath = fixture(
      "ai-agent-sandbox",
      "codex-danger",
      ".codex",
      "config.toml",
    );
    const safePath = fixture(
      "ai-agent-sandbox",
      "codex-workspace-write",
      ".codex",
      "config.toml",
    );
    const contents = new Map(
      [dangerPath, safePath].map((filePath) => [
        filePath,
        readTextFile(filePath, "utf-8"),
      ]),
    );
    const { mcpConfigParser } = await esmock("./mcpConfigParser.js", {
      "../core/boundedFile.js": {
        readRegularTextFile: (filePath) => contents.get(filePath),
      },
      "./unicodeScan.js": {
        scanTextForHiddenUnicode: () => ({ hasHiddenUnicode: false }),
      },
    });
    const result = mcpConfigParser.parse([dangerPath, safePath]);
    assert.strictEqual(result.services.length, 0);
    assert.strictEqual(result.components.length, 2);
    const danger = result.components.find((component) =>
      (getProp(component, "internal:SrcFile") || "").includes("codex-danger"),
    );
    assert.strictEqual(
      getProp(danger, "cdx:agent:sandboxMode"),
      "danger-full-access",
    );
    assert.strictEqual(getProp(danger, "cdx:agent:permissionBypass"), "true");
    const safe = result.components.find((component) =>
      (getProp(component, "internal:SrcFile") || "").includes(
        "codex-workspace-write",
      ),
    );
    assert.strictEqual(
      getProp(safe, "cdx:agent:sandboxMode"),
      "workspace-write",
    );
    assert.strictEqual(getProp(safe, "cdx:agent:permissionBypass"), undefined);
  });

  it("reads only scalar command, argument, type, name and version values", async () => {
    const nested = Array.from({ length: 2000 }).reduce(
      (value) => [value, 0],
      "a".repeat(100000),
    );
    const started = Date.now();
    const result = await parseWithConfig({
      mcpServers: {
        broken: {
          args: ["-y", "@modelcontextprotocol/server-memory", nested],
          command: { toString: 1 },
          name: nested,
          type: { toString: 1 },
          version: nested,
        },
        healthy: {
          args: ["-y", "@modelcontextprotocol/server-memory"],
          command: "npx",
        },
      },
    });
    assert.ok(Date.now() - started < 5000, "nested values must stay cheap");
    assert.deepStrictEqual(
      result.services.map((service) => service.name).sort(),
      ["broken", "healthy"],
    );
    assert.strictEqual(result.services[0].version, "latest");
  });
});
