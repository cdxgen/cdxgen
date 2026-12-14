import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  classifyConnectionUri,
  classifySslMode,
  connectionParams,
  parseTransportSettings,
  transportConfigComponents,
} from "./transportConfig.js";

const fixtureDir = join(
  fileURLToPath(new URL(".", import.meta.url)),
  "..",
  "..",
  "test",
  "data",
  "cbom-transport-config",
);
const readFixture = (name) => readFileSync(join(fixtureDir, name), "utf-8");
const byProtocol = (findings, protocol) =>
  findings.filter((f) => f.protocol === protocol);

describe("parseTransportSettings() (#5005)", () => {
  it("reads Spring properties: Kafka SASL_SSL is tls, sslmode=disable is cleartext", () => {
    const findings = parseTransportSettings(
      "properties",
      readFixture("application.properties"),
    );
    assert.deepStrictEqual(
      byProtocol(findings, "kafka").map((f) => f.transport),
      ["tls"],
    );
    assert.deepStrictEqual(
      byProtocol(findings, "postgres").map((f) => [f.transport, f.line]),
      [
        ["tls", 2],
        ["cleartext", 3],
      ],
    );
  });

  it("classifies DSNs in .env.example, including the negative controls", () => {
    const findings = parseTransportSettings("env", readFixture(".env.example"));
    assert.deepStrictEqual(
      byProtocol(findings, "postgres").map((f) => f.transport),
      ["tls"],
    );
    assert.deepStrictEqual(
      byProtocol(findings, "redis")
        .map((f) => f.transport)
        .sort(),
      ["cleartext", "tls"],
      "rediss:// is tls, redis:// is the cleartext negative control",
    );
    assert.deepStrictEqual(
      byProtocol(findings, "amqp").map((f) => f.transport),
      ["tls"],
    );
    assert.deepStrictEqual(
      byProtocol(findings, "mongodb").map((f) => f.transport),
      ["tls"],
      "mongodb+srv:// requires TLS",
    );
  });

  it("walks nested YAML and reads a stated minimum version", () => {
    const findings = parseTransportSettings("yaml", readFixture("values.yaml"));
    assert.deepStrictEqual(
      byProtocol(findings, "kafka").map((f) => f.transport),
      ["cleartext"],
    );
    assert.deepStrictEqual(
      byProtocol(findings, "postgres").map((f) => f.transport),
      ["tls"],
    );
    assert.deepStrictEqual(
      byProtocol(findings, "redis").map((f) => f.transport),
      ["tls"],
    );
    assert.deepStrictEqual(
      byProtocol(findings, "tls").map((f) => f.minVersion),
      ["1.2"],
    );
  });

  it("never copies a configured value into a component", () => {
    const findings = parseTransportSettings("env", readFixture(".env.example"));
    const components = transportConfigComponents(
      "env",
      ".env.example",
      findings,
    );
    const serialized = JSON.stringify(components);
    for (const secret of [
      "s3cretpw",
      "guestpass",
      "mongopass",
      "db.internal",
    ]) {
      assert.strictEqual(
        serialized.includes(secret),
        false,
        `component output must not contain ${secret}`,
      );
    }
    const redis = components.find(
      (c) => c.cryptoProperties.protocolProperties.type === "tls",
    );
    assert.ok(redis);
    assert.ok(
      redis.properties.some(
        (p) => p.name === "cdx:service:transport" && p.value === "tls",
      ),
    );
    const cleartext = transportConfigComponents(
      "env",
      ".env.example",
      byProtocol(findings, "redis"),
    ).find((c) =>
      c.properties.some(
        (p) => p.name === "cdx:service:transport" && p.value === "cleartext",
      ),
    );
    assert.ok(cleartext, "the redis:// control stays cleartext");
    assert.strictEqual(
      cleartext.cryptoProperties.protocolProperties.type,
      "other",
    );
  });

  it("reads colon-separated and escaped .properties forms and JDBC TLS flags", () => {
    const findings = parseTransportSettings(
      "properties",
      readFixture("jdbc-clients.properties"),
    );
    assert.deepStrictEqual(
      findings.map((f) => [f.protocol, f.transport, f.line]),
      [
        ["postgres", "cleartext", 2],
        ["postgres", "cleartext", 3],
        ["mysql", "cleartext", 4],
        ["mysql", "cleartext", 5],
        ["sqlserver", "cleartext", 6],
        ["sqlserver", "tls", 7],
        ["mongodb", "cleartext", 8],
        ["postgres", "opportunistic", 9],
      ],
    );
    const serialized = JSON.stringify(
      transportConfigComponents(
        "properties",
        "jdbc-clients.properties",
        findings,
      ),
    );
    for (const secret of ["evpass", "fbpass", "orders.internal", "events:"]) {
      assert.strictEqual(
        serialized.includes(secret),
        false,
        `component output must not contain ${secret}`,
      );
    }
  });

  it("classifies URLs inside YAML lists with their own lines", () => {
    const findings = parseTransportSettings(
      "yaml",
      readFixture("values-lists.yaml"),
    );
    assert.deepStrictEqual(
      findings.map((f) => [f.protocol, f.transport, f.line]),
      [
        ["redis", "cleartext", 3],
        ["redis", "tls", 4],
        ["amqp", "cleartext", 6],
        ["amqp", "tls", 7],
      ],
    );
  });

  it("locates findings in a large values file in one pass", () => {
    const blocks = [];
    for (let index = 0; index < 4000; index++) {
      blocks.push(
        `svc${index}:\n  url: redis://cache${index}.internal:6379\n  note: ${"x".repeat(150)}`,
      );
    }
    const text = `${blocks.join("\n")}\n`;
    assert.ok(text.length > 700_000);
    // Count the substring searches instead of timing the runner: locating
    // each finding from a per-key cursor costs a few searches per finding,
    // while scanning every line for every pair cost millions here.
    const includes = String.prototype.includes;
    let searches = 0;
    String.prototype.includes = function (...args) {
      searches++;
      return includes.apply(this, args);
    };
    let findings;
    try {
      findings = parseTransportSettings("yaml", text);
    } finally {
      String.prototype.includes = includes;
    }
    assert.strictEqual(findings.length, 4000);
    assert.ok(
      findings.every(
        (f, index) => index === 0 || f.line > findings[index - 1].line,
      ),
      "repeated keys advance through the document",
    );
    assert.ok(
      searches <= 16 * findings.length,
      `${searches} substring searches for ${findings.length} findings`,
    );
  });

  it("yields nothing for settings that state no transport", () => {
    assert.deepStrictEqual(
      parseTransportSettings(
        "properties",
        "spring.datasource.url=jdbc:postgresql://db/app\nunrelated.value=1\n",
      ),
      [],
    );
  });
});

describe("connection string classification (#5005)", () => {
  it("shares one sslmode table: prefer and allow are opportunistic", () => {
    assert.strictEqual(classifySslMode("prefer"), "opportunistic");
    assert.strictEqual(classifySslMode("ALLOW"), "opportunistic");
    assert.strictEqual(classifySslMode("PREFERRED"), "opportunistic");
    assert.strictEqual(classifySslMode("verify-full"), "tls");
    assert.strictEqual(classifySslMode("DISABLED"), "cleartext");
    assert.strictEqual(classifySslMode("constructor"), undefined);
  });

  it("reads query and semicolon parameters without the userinfo part", () => {
    const params = connectionParams(
      "jdbc:sqlserver://h:1433;user=sa;encrypt=false?x=1",
    );
    assert.strictEqual(params.get("encrypt"), "false");
    assert.strictEqual(params.get("x"), "1");
    assert.strictEqual(
      connectionParams("postgres://u:p@h/db").size,
      0,
      "no parameters, no userinfo",
    );
  });

  it("mongodb:// is cleartext unless tls or ssl is on", () => {
    assert.strictEqual(
      classifyConnectionUri("mongodb://h/db").transport,
      "cleartext",
    );
    assert.strictEqual(
      classifyConnectionUri("mongodb://h/db?ssl=true").transport,
      "tls",
    );
    assert.strictEqual(
      classifyConnectionUri("mongodb+srv://h/db?tls=false").transport,
      "cleartext",
    );
    assert.strictEqual(
      classifyConnectionUri("postgres://h/db"),
      undefined,
      "a Postgres URL without a stated mode stays unclassified",
    );
  });
});
