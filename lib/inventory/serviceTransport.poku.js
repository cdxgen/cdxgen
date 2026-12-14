import { assert, describe, it } from "poku";

import { applyServiceTransportFacts } from "./serviceTransport.js";

const prop = (holder, name) =>
  holder.properties?.find((p) => p.name === name)?.value;

const stack = (version, klass) => ({
  type: "library",
  name: "openssl",
  version,
  "bom-ref": `pkg:deb/debian/libssl3@${version}`,
  properties: [{ name: "cdx:crypto:tls:defaultKeyExchange", value: klass }],
});

describe("applyServiceTransportFacts() (#5003)", () => {
  it("links an https service to the single TLS stack and copies its class", () => {
    const bom = {
      components: [stack("3.0.13", "classical")],
      services: [
        { name: "api-client", endpoints: ["https://api.example.com/v1"] },
      ],
    };
    applyServiceTransportFacts(bom);
    const [service] = bom.services;
    assert.strictEqual(prop(service, "cdx:service:transport"), "tls");
    assert.strictEqual(
      prop(service, "cdx:service:tlsStackRef"),
      "pkg:deb/debian/libssl3@3.0.13",
    );
    assert.strictEqual(
      prop(service, "cdx:service:tlsDefaultKeyExchange"),
      "classical",
    );
  });

  it("a rebuild on a hybrid-default stack changes the class without a code change", () => {
    const bom = {
      components: [stack("3.5.0", "hybrid-pq")],
      services: [
        { name: "api-client", endpoints: ["https://api.example.com"] },
      ],
    };
    applyServiceTransportFacts(bom);
    assert.strictEqual(
      prop(bom.services[0], "cdx:service:tlsDefaultKeyExchange"),
      "hybrid-pq",
    );
  });

  it("derives cleartext and sslmode-driven transports from endpoint URLs", () => {
    const bom = {
      components: [],
      services: [
        { name: "legacy", endpoints: ["http://legacy.example.com"] },
        {
          name: "db",
          endpoints: ["jdbc:postgresql://db/app?sslmode=require"],
        },
        {
          name: "db-plain",
          endpoints: ["postgres://db/app?sslmode=disable"],
        },
        { name: "mystery", endpoints: ["tcp://queue:5672"] },
      ],
    };
    applyServiceTransportFacts(bom);
    assert.deepStrictEqual(
      bom.services.map((s) => prop(s, "cdx:service:transport")),
      ["cleartext", "tls", "cleartext", "unknown"],
    );
  });

  it("links nothing when two stacks are inventoried", () => {
    const bom = {
      components: [stack("3.0.13", "classical"), stack("3.5.0", "hybrid-pq")],
      services: [{ name: "api", endpoints: ["https://api.example.com"] }],
    };
    applyServiceTransportFacts(bom);
    assert.strictEqual(prop(bom.services[0], "cdx:service:transport"), "tls");
    assert.strictEqual(
      prop(bom.services[0], "cdx:service:tlsStackRef"),
      undefined,
    );
  });

  it("keeps a producer's stated transport and is idempotent", () => {
    const bom = {
      components: [stack("3.5.0", "hybrid-pq")],
      services: [
        {
          name: "mtls-svc",
          endpoints: ["https://svc.example.com"],
          properties: [{ name: "cdx:service:transport", value: "mtls" }],
        },
      ],
    };
    applyServiceTransportFacts(bom);
    applyServiceTransportFacts(bom);
    const [service] = bom.services;
    assert.strictEqual(prop(service, "cdx:service:transport"), "mtls");
    assert.strictEqual(
      service.properties.filter((p) => p.name === "cdx:service:transport")
        .length,
      1,
    );
    assert.strictEqual(
      prop(service, "cdx:service:tlsStackRef"),
      "pkg:deb/debian/libssl3@3.5.0",
    );
  });

  it("agrees with the configuration reader on opportunistic and cleartext URLs", () => {
    const bom = {
      components: [],
      services: [
        { name: "pg-prefer", endpoints: ["postgres://db/app?sslmode=prefer"] },
        { name: "pg-allow", endpoints: ["postgres://db/app?sslmode=allow"] },
        { name: "mongo", endpoints: ["mongodb://db:27017/app"] },
        {
          name: "mysql",
          endpoints: ["jdbc:mysql://db/app?useSSL=false"],
        },
        {
          name: "mssql",
          endpoints: ["jdbc:sqlserver://db:1433;encrypt=true"],
        },
      ],
    };
    applyServiceTransportFacts(bom);
    assert.deepStrictEqual(
      bom.services.map((s) => prop(s, "cdx:service:transport")),
      ["opportunistic", "opportunistic", "cleartext", "cleartext", "tls"],
    );
  });

  it("needs a truthy mTLS switch, not a name that contains mtls", () => {
    const bom = {
      components: [stack("3.0.13", "classical")],
      services: [
        {
          name: "off",
          endpoints: ["http://a"],
          properties: [{ name: "cdx:service:mtlsEnabled", value: "false" }],
        },
        {
          name: "on",
          endpoints: ["https://b"],
          properties: [{ name: "cdx:service:mtlsEnabled", value: "true" }],
        },
        {
          name: "auth-mode",
          endpoints: ["https://c"],
          properties: [{ name: "x-auth", value: "MTLS" }],
        },
        {
          name: "unrelated",
          endpoints: ["https://d"],
          properties: [{ name: "docs:mtls-guide-url", value: "mtls" }],
        },
      ],
    };
    applyServiceTransportFacts(bom);
    assert.deepStrictEqual(
      bom.services.map((s) => prop(s, "cdx:service:transport")),
      ["cleartext", "mtls", "mtls", "tls"],
    );
  });
});
