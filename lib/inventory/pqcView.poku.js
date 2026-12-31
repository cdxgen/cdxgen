import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { loadBomForAnalysis, renderCycloneDx20 } from "./cyclonedx20.js";
import {
  cbomCsv,
  classifyBomForPqcView,
  diffCboms,
  PQC_MIGRATION_ACTIONS,
  PQC_RULE_ACTIONS,
  pqcMigrationGroups,
} from "./pqcView.js";

const prop = (name, value) => ({ name, value });
const algorithm = (name, oid, properties = [], extra = {}) => ({
  type: "cryptographic-asset",
  name,
  "bom-ref": `crypto/algorithm/${name}@${oid}`,
  cryptoProperties: { assetType: "algorithm", oid, ...extra },
  properties,
});
const x25519 = () =>
  algorithm("x25519", "1.3.101.110", [
    prop("cdx:crypto:pqc:class", "quantum-vulnerable-key-establishment"),
    prop("cdx:crypto:pqc:replacement", "ML-KEM-768"),
  ]);
const mlkem = () => algorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2");

describe("pqcMigrationGroups() (#4969)", () => {
  it("groups items under the actions with their step", () => {
    const bom = {
      components: [
        x25519(),
        {
          type: "cryptographic-asset",
          name: "openssl",
          "bom-ref": "pkg:deb/debian/openssl@3.0.13",
          properties: [
            prop("cdx:crypto:tls:defaultKeyExchange", "classical"),
            prop("cdx:crypto:tls:hybridPqFrom", "openssl@>=3.5.0"),
          ],
        },
        {
          type: "library",
          name: "bcprov-jdk18on",
          version: "1.70",
          properties: [
            prop("cdx:crypto:pqc:libraryHasPqApi", "false"),
            prop("cdx:crypto:pqc:libraryReadyFrom", "1.79"),
          ],
        },
      ],
    };
    const groups = pqcMigrationGroups(bom);
    assert.deepStrictEqual(
      groups.map((g) => g.id),
      ["inventory", "tls", "ca", "resign", "update", "triage", "unassessed"],
    );
    const tls = groups.find((g) => g.id === "tls");
    assert.ok(tls.items.some((i) => i.step.includes("3.5.0")));
    const update = groups.find((g) => g.id === "update");
    assert.strictEqual(update.items.length, 1);
    assert.ok(update.items[0].step.includes("1.79"));
    const triage = groups.find((g) => g.id === "triage");
    assert.ok(
      triage.items.some((i) => i.name === "x25519"),
      "classical key establishment outside TLS is the triage item",
    );
    assert.ok(
      groups[0].notAssessed,
      "no coverage facts: inventory says what was not assessed",
    );
  });

  it("does not treat a TLS provides edge as reaching a classical algorithm (#5057)", () => {
    const tls = {
      type: "cryptographic-asset",
      name: "TLS 1.3",
      "bom-ref": "crypto/protocol/tls@1.3",
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: { type: "tls", version: "1.3" },
      },
      properties: [],
    };
    const xRef = "crypto/algorithm/x25519@1.3.101.110";
    const triageFor = (dependency) =>
      pqcMigrationGroups({
        components: [x25519(), structuredClone(tls)],
        dependencies: [dependency],
      }).find((g) => g.id === "triage");
    // A provides edge alone does not imply the algorithm is in use by
    // the TLS stack, so the classical algorithm stays in triage.
    assert.ok(
      triageFor({
        ref: "crypto/protocol/tls@1.3",
        provides: [xRef],
      }).items.some((i) => i.name === "x25519"),
    );
    // A dependsOn edge does reach it from TLS, so it leaves triage.
    assert.strictEqual(
      triageFor({
        ref: "crypto/protocol/tls@1.3",
        dependsOn: [xRef],
      }).items.length,
      0,
    );
  });

  it("follows an object-form dependsOn entry from TLS", () => {
    const tls = {
      type: "cryptographic-asset",
      name: "TLS 1.3",
      "bom-ref": "crypto/protocol/tls@1.3",
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: { type: "tls", version: "1.3" },
      },
      properties: [],
    };
    const bom = {
      components: [x25519(), tls],
      dependencies: [
        {
          ref: "crypto/protocol/tls@1.3",
          // A foreign 1.7 document spells the entry as an object; the
          // classical algorithm is still reached from TLS and leaves triage.
          dependsOn: [{ ref: "crypto/algorithm/x25519@1.3.101.110" }],
        },
      ],
    };
    const triage = pqcMigrationGroups(bom).find((g) => g.id === "triage");
    assert.strictEqual(triage.items.length, 0);
  });

  it("keeps a hybrid constituent out of triage", () => {
    const bom = {
      components: [
        {
          ...x25519(),
          properties: [
            ...x25519().properties,
            prop("cdx:crypto:pqc:hybridConstituent", "ML-KEM-768"),
          ],
        },
        mlkem(),
      ],
    };
    const triage = pqcMigrationGroups(bom).find((g) => g.id === "triage");
    assert.strictEqual(triage.items.length, 0);
  });
});

describe("diffCboms() (#4969)", () => {
  it("reports added, removed and changed by identity, not bom-ref", () => {
    const oldBom = {
      components: [x25519(), algorithm("RSA-2048", "1.2.840.113549.1.1.1")],
    };
    const newBom = {
      components: [
        // Same identity, different bom-ref spelling and a new class fact.
        {
          ...x25519(),
          "bom-ref": "foreign/x25519-ref",
          properties: [prop("cdx:crypto:pqc:replacement", "ML-KEM-768")],
        },
        mlkem(),
      ],
    };
    const diff = diffCboms(oldBom, newBom);
    assert.deepStrictEqual(
      diff.added.map((c) => c.name),
      ["ML-KEM-768"],
    );
    assert.deepStrictEqual(
      diff.removed.map((c) => c.name),
      ["RSA-2048"],
    );
    assert.strictEqual(diff.changed.length, 1);
    assert.strictEqual(diff.changed[0].name, "x25519");
  });

  it("reports no change for identical inventories", () => {
    const bom = { components: [x25519()] };
    const diff = diffCboms(bom, structuredClone(bom));
    assert.deepStrictEqual(diff, { added: [], removed: [], changed: [] });
  });
});

describe("cbomCsv() (#4969)", () => {
  it("emits one row per occurrence with the inventory columns", () => {
    const bom = {
      components: [
        {
          ...algorithm("AES-256-GCM", "2.16.840.1.101.3.4.1.46", [], {
            algorithmProperties: {
              primitive: "ae",
              parameterSetIdentifier: "256",
              cryptoFunctions: ["encrypt", "decrypt"],
            },
          }),
          evidence: {
            occurrences: [
              {
                location: "src/a.js",
                line: 4,
                symbol: "node:crypto.createCipheriv",
              },
              { location: "src/b.js", line: 9 },
            ],
          },
        },
      ],
    };
    const csv = cbomCsv(bom);
    const lines = csv.trim().split("\n");
    assert.strictEqual(
      lines[0],
      "component,version,algorithm,oid,function,keySize,location,exposure",
    );
    assert.strictEqual(lines.length, 3);
    assert.ok(lines[1].includes("src/a.js:4 (node:crypto.createCipheriv)"));
    assert.ok(lines[2].includes("src/b.js:9"));
  });
});

describe("renderMarkdownReport() (#4969)", () => {
  it("groups findings by category under the policy profile", async () => {
    const { renderMarkdownReport } = await import("../audit/reporters.js");
    const text = renderMarkdownReport({
      results: [
        {
          source: "foreign.json",
          coverage: {
            pqcClassification: { classified: 2, cnsaClassified: 1 },
          },
          findings: [
            {
              ruleId: "PQC-001",
              category: "cbom-pqc",
              severity: "medium",
              message: "x25519 establishes keys classically",
              mitigation: "Replace with ML-KEM-768",
            },
            {
              ruleId: "CBS-001",
              category: "cbom-security",
              severity: "high",
              message: "MD5 is weak",
              mitigation: "Use SHA-256",
            },
          ],
        },
      ],
    });
    assert.ok(text.includes("# cdx-audit report"));
    assert.ok(text.includes("Policy profile:"));
    assert.ok(text.includes("PQC classification on read: 2 classified"));
    assert.ok(text.includes("### cbom-pqc (1)"));
    assert.ok(text.includes("**PQC-001** (medium)"));
    assert.ok(text.includes("Step: Replace with ML-KEM-768"));
    // cbom-pqc sorts before cbom-security alphabetically.
    assert.ok(text.indexOf("cbom-pqc") < text.indexOf("cbom-security"));
  });
});

describe("pqcMigrationGroups() review fixes", () => {
  const group = (bom, id) =>
    pqcMigrationGroups(bom).find((entry) => entry.id === id);
  const tls = (ref, protocolProperties = {}) => ({
    type: "cryptographic-asset",
    name: "tls",
    "bom-ref": ref,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls", ...protocolProperties },
    },
  });

  it("keeps algorithms a TLS protocol reaches out of triage", () => {
    const ecdh = algorithm("ECDH", "1.3.132.1.12", [
      prop("cdx:crypto:pqc:class", "quantum-vulnerable-key-establishment"),
    ]);
    const viaSuite = {
      components: [
        x25519(),
        ecdh,
        tls("crypto/protocol/tls-config/nginx.conf", {
          cipherSuites: [{ name: "ECDHE", algorithms: [ecdh["bom-ref"]] }],
        }),
      ],
    };
    assert.deepStrictEqual(
      group(viaSuite, "triage").items.map((entry) => entry.name),
      ["x25519"],
    );
    const viaCombiner = {
      components: [
        x25519(),
        mlkem(),
        {
          ...algorithm("X25519MLKEM768", "none"),
          "bom-ref": "crypto/algorithm/X25519MLKEM768",
        },
        tls("crypto/protocol/tls@1.3"),
      ],
      dependencies: [
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768"],
        },
        {
          ref: "crypto/algorithm/X25519MLKEM768",
          dependsOn: [x25519()["bom-ref"], mlkem()["bom-ref"]],
        },
      ],
    };
    assert.strictEqual(group(viaCombiner, "triage").items.length, 0);
  });

  it("lists only classically asymmetric key pairs under re-sign", () => {
    const key = (name, type, algorithmRef) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": name,
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: { type, algorithmRef },
      },
    });
    const rsa = algorithm("RSA-2048", "1.2.840.113549.1.1.1", [
      prop("cdx:crypto:pqc:class", "quantum-vulnerable-public-key"),
    ]);
    const bom = {
      components: [
        rsa,
        key("aes.key", "secret-key", "crypto/algorithm/AES-256"),
        key(
          "mldsa.pem",
          "private-key",
          "crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18",
        ),
        key("rsa.pem", "private-key", rsa["bom-ref"]),
        key(
          "ecdsa.pub",
          "public-key",
          "crypto/algorithm/ECDSA@1.2.840.10045.2.1",
        ),
      ],
    };
    assert.deepStrictEqual(
      group(bom, "resign").items.map((entry) => entry.name),
      ["rsa.pem", "ecdsa.pub"],
    );
  });

  it("names the successor package in the update step", () => {
    const bom = {
      components: [
        {
          type: "library",
          name: "bcprov-jdk15on",
          purl: "pkg:maven/org.bouncycastle/bcprov-jdk15on@1.70",
          properties: [
            prop("cdx:crypto:pqc:libraryHasPqApi", "false"),
            prop("cdx:crypto:pqc:libraryReadyFrom", "1.79"),
          ],
        },
      ],
    };
    assert.strictEqual(
      group(bom, "update").items[0].step,
      "move to bcprov-jdk18on 1.79 or later",
    );
  });

  // #5083: an image on a classical system library moves its base image, a
  // project upgrades the package, and an OpenSSH below 9.0 gets the same
  // treatment through its own hybrid-from fact.
  const tlsPackage = (purl, inherited) => ({
    type: "library",
    name: "libssl3",
    purl,
    properties: [
      prop("cdx:crypto:tls:defaultKeyExchange", "classical"),
      prop("cdx:crypto:tls:hybridPqFrom", "3.5.0"),
      prop("cdx:crypto:tls:hybridPqSource", "openssl@>=3.5.0,<4.0.0"),
      ...(inherited
        ? [prop("cdx:crypto:tls:defaultInherited", "openssl")]
        : []),
    ],
  });

  it("composes the base image step for an image on OpenSSL 3.0", () => {
    const bom = {
      metadata: {
        component: {
          "bom-ref": "pkg:container/openssl-image@latest",
          type: "container",
          name: "openssl-image",
        },
      },
      components: [
        tlsPackage("pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.18?arch=amd64"),
        tlsPackage(
          "pkg:deb/ubuntu/nginx@1.18.0-6ubuntu14.6?arch=amd64",
          "inherited",
        ),
      ],
    };
    const tls = group(bom, "tls");
    for (const item of tls.items) {
      assert.strictEqual(
        item.step,
        "move the base image openssl-image to one that ships openssl 3.5.0 or later",
      );
    }
  });

  it("names the image by its recorded reference, not the subject's directory name", () => {
    const bom = {
      metadata: {
        component: {
          "bom-ref": "pkg:container/work@latest",
          type: "container",
          name: "work",
        },
        properties: [prop("oci:image:RepoTag", "registry.example/app:1.2")],
      },
      components: [
        tlsPackage("pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.18?arch=amd64"),
      ],
    };
    assert.strictEqual(
      group(bom, "tls").items[0].step,
      "move the base image registry.example/app:1.2 to one that ships openssl 3.5.0 or later",
    );
  });

  it("keeps the plain upgrade step outside a container subject", () => {
    const bom = {
      metadata: {
        component: {
          "bom-ref": "pkg:npm/app@1.0.0",
          type: "application",
          name: "app",
        },
      },
      components: [
        tlsPackage("pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.18?arch=amd64"),
      ],
    };
    assert.strictEqual(
      group(bom, "tls").items[0].step,
      "upgrade to 3.5.0 or later",
    );
  });

  it("gives an OpenSSH below 9.0 an update step naming package and version", () => {
    const bom = {
      metadata: {
        component: {
          "bom-ref": "pkg:container/openssh-image@latest",
          type: "container",
          name: "openssh-image",
        },
      },
      components: [
        {
          type: "library",
          name: "openssh-server",
          purl: "pkg:deb/ubuntu/openssh-server@1%3A8.9p1-3ubuntu0.10",
          properties: [
            prop("cdx:crypto:ssh:defaultKeyExchange", "curve25519-sha256"),
            prop("cdx:crypto:ssh:defaultHybridPq", "false"),
            prop("cdx:crypto:ssh:hybridPqFrom", "9.0"),
            prop("cdx:crypto:ssh:hybridPqSource", "openssh@>=9.0,<9.9"),
            prop(
              "cdx:crypto:ssh:hybridPqSourceUrl",
              "https://www.openssh.com/txt/release-9.0",
            ),
          ],
        },
      ],
    };
    const update = group(bom, "update");
    assert.strictEqual(update.items.length, 1);
    assert.strictEqual(
      update.items[0].step,
      "move the base image openssh-image to one that ships openssh-server 9.0 or later (https://www.openssh.com/txt/release-9.0)",
    );
    const project = {
      metadata: {
        component: {
          "bom-ref": "pkg:deb/ubuntu/ssh-bundle@1.0",
          type: "application",
          name: "ssh-bundle",
        },
      },
      components: [
        {
          type: "library",
          name: "openssh-server",
          purl: "pkg:deb/ubuntu/openssh-server@1%3A8.9p1-3ubuntu0.10",
          properties: [
            prop("cdx:crypto:ssh:defaultKeyExchange", "curve25519-sha256"),
            prop("cdx:crypto:ssh:hybridPqFrom", "9.0"),
            prop("cdx:crypto:ssh:hybridPqSource", "openssh@>=9.0,<9.9"),
            prop(
              "cdx:crypto:ssh:hybridPqSourceUrl",
              "https://www.openssh.com/txt/release-9.0",
            ),
          ],
        },
      ],
    };
    assert.strictEqual(
      group(project, "update").items[0].step,
      "move to openssh-server 9.0 or later (https://www.openssh.com/txt/release-9.0)",
    );
  });

  it("names the Go module path and does not move a base image for a brew package", () => {
    const source = prop(
      "cdx:crypto:ssh:hybridPqSourceUrl",
      "https://www.openssh.com/txt/release-9.0",
    );
    const sshFacts = [
      prop("cdx:crypto:ssh:defaultKeyExchange", "curve25519-sha256"),
      prop("cdx:crypto:ssh:hybridPqFrom", "9.0"),
      source,
    ];
    const bom = {
      metadata: {
        component: {
          "bom-ref": "pkg:container/img@latest",
          type: "container",
          name: "img",
        },
      },
      components: [
        {
          type: "library",
          name: "crypto",
          purl: "pkg:golang/golang.org/x/crypto@v0.30.0",
          properties: sshFacts,
        },
        {
          type: "library",
          name: "openssh",
          purl: "pkg:brew/openssh@8.9",
          properties: sshFacts,
        },
      ],
    };
    const steps = group(bom, "update").items.map((item) => item.step);
    assert.deepStrictEqual(steps.sort(), [
      "move to golang.org/x/crypto/ssh 9.0 or later (https://www.openssh.com/txt/release-9.0)",
      "move to openssh 9.0 or later (https://www.openssh.com/txt/release-9.0)",
    ]);
  });

  it("maps every cbom-pqc rule to one of the six actions", () => {
    const ids = new Set(PQC_MIGRATION_ACTIONS.map((action) => action.id));
    for (const [ruleId, action] of Object.entries(PQC_RULE_ACTIONS)) {
      assert.ok(ids.has(action), `${ruleId} -> ${action}`);
    }
    const pack = readFileSync(
      join(
        dirname(fileURLToPath(import.meta.url)),
        "..",
        "..",
        "data",
        "rules",
        "cbom-pqc.yaml",
      ),
      "utf-8",
    );
    const packIds = [...pack.matchAll(/^- id: (PQC-\d+)$/gm)].map((m) => m[1]);
    assert.ok(packIds.length >= 12, `read ${packIds.length} cbom-pqc rules`);
    assert.deepStrictEqual(
      packIds.filter((ruleId) => !(ruleId in PQC_RULE_ACTIONS)),
      [],
    );
    assert.deepStrictEqual(
      Object.keys(PQC_RULE_ACTIONS).filter(
        (ruleId) => !packIds.includes(ruleId),
      ),
      [],
    );
  });
});

describe("diffCboms() identity and facts (review)", () => {
  const tls = (version, extra = {}) => ({
    type: "cryptographic-asset",
    name: "tls",
    "bom-ref": `crypto/protocol/tls@${version}`,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls", version },
    },
    ...extra,
  });
  const config = (location, hybrid) => ({
    type: "cryptographic-asset",
    name: "nginx.conf",
    "bom-ref": `crypto/protocol/tls-config/${encodeURIComponent(location)}`,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls" },
    },
    properties: [prop("cdx:crypto:tls:configuredHybridPq", String(hybrid))],
  });
  const key = (algorithmRef) => ({
    type: "cryptographic-asset",
    name: "signing.pem",
    "bom-ref": `k/${algorithmRef}`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: { type: "private-key", algorithmRef },
    },
  });

  it("keys protocols by version", () => {
    const diff = diffCboms(
      { components: [tls("1.2")] },
      { components: [tls("1.3")] },
    );
    assert.deepStrictEqual(
      [
        diff.added.map((c) => c["bom-ref"]),
        diff.removed.map((c) => c["bom-ref"]),
      ],
      [["crypto/protocol/tls@1.3"], ["crypto/protocol/tls@1.2"]],
    );
  });

  it("keys configuration protocols by their place and names the changed fact", () => {
    const diff = diffCboms(
      {
        components: [
          config("a/nginx.conf", true),
          config("b/nginx.conf", false),
        ],
      },
      {
        components: [
          config("a/nginx.conf", false),
          config("b/nginx.conf", true),
        ],
      },
    );
    assert.deepStrictEqual(diff.changed, [
      {
        ref: "crypto/protocol/tls-config/a%2Fnginx.conf",
        name: "nginx.conf",
        changes: [
          { fact: "configuredHybridPq", before: "true", after: "false" },
        ],
      },
      {
        ref: "crypto/protocol/tls-config/b%2Fnginx.conf",
        name: "nginx.conf",
        changes: [
          { fact: "configuredHybridPq", before: "false", after: "true" },
        ],
      },
    ]);
  });

  it("keys protocols with evidence by their occurrence locations", () => {
    const at = (location) =>
      tls("1.3", { evidence: { occurrences: [{ location }] } });
    const diff = diffCboms(
      { components: [at("a.conf")] },
      { components: [at("a.conf"), at("b.conf")] },
    );
    assert.strictEqual(diff.added.length, 1);
    assert.strictEqual(diff.changed.length, 0);
  });

  it("reports a key rotated to another algorithm", () => {
    const diff = diffCboms(
      { components: [key("crypto/algorithm/RSA")] },
      { components: [key("crypto/algorithm/ML-DSA-65")] },
    );
    assert.strictEqual(diff.added.length, 1);
    assert.strictEqual(diff.removed.length, 1);
  });

  it("reports a signature algorithm change stated only as a related asset on raw foreign BOMs", () => {
    const withSignature = (algorithmRef, oid, name) => ({
      components: [
        {
          type: "cryptographic-asset",
          "bom-ref": algorithmRef,
          name,
          cryptoProperties: {
            assetType: "algorithm",
            oid,
            algorithmProperties: { primitive: "signature" },
          },
        },
        {
          type: "cryptographic-asset",
          "bom-ref": "certificate/root",
          name: "Synthetic root CA",
          cryptoProperties: {
            assetType: "certificate",
            certificateProperties: {
              fingerprint: { content: "aa" },
              subjectName: "CN=Synthetic root CA",
              issuerName: "CN=Synthetic root CA",
              relatedCryptographicAssets: [
                { type: "algorithm", ref: algorithmRef },
              ],
            },
          },
        },
      ],
    });
    const diff = diffCboms(
      withSignature(
        "algorithm/old",
        "1.2.840.10045.4.3.3",
        "ECDSA-P-384-SHA-384",
      ),
      withSignature("algorithm/new", "2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
    );
    assert.deepStrictEqual(diff.changed, [
      {
        ref: "certificate/root",
        name: "Synthetic root CA",
        changes: [
          {
            fact: "signatureAlgorithm",
            before: "1.2.840.10045.4.3.3",
            after: "2.16.840.1.101.3.4.3.18",
          },
        ],
      },
    ]);
  });

  it("reports a new algorithm use as a locations change", () => {
    const aes = (locations) => ({
      ...algorithm("AES-256-GCM", "2.16.840.1.101.3.4.1.46"),
      evidence: { occurrences: locations.map((location) => ({ location })) },
    });
    const diff = diffCboms(
      { components: [aes(["a.js"])] },
      { components: [aes(["a.js", "b.js"])] },
    );
    assert.deepStrictEqual(diff.changed[0].changes, [
      { fact: "locations", before: "a.js", after: "a.js,b.js" },
    ]);
  });
});

describe("classifyBomForPqcView() (review)", () => {
  it("classifies a foreign BOM on a copy", () => {
    const foreign = {
      components: [
        algorithm("x25519", "1.3.101.110", [], {
          algorithmProperties: { primitive: "key-agree" },
        }),
      ],
    };
    const classified = classifyBomForPqcView(foreign);
    const props = Object.fromEntries(
      classified.components[0].properties.map((p) => [p.name, p.value]),
    );
    assert.strictEqual(
      props["cdx:crypto:pqc:class"],
      "quantum-vulnerable-key-establishment",
    );
    assert.strictEqual(props["cdx:crypto:pqc:replacement"], "ML-KEM-768");
    assert.ok(props["cdx:crypto:cnsa:status"]);
    assert.deepStrictEqual(foreign.components[0].properties, []);
    const diff = diffCboms(
      classifyBomForPqcView(foreign),
      classifyBomForPqcView(structuredClone(classified)),
    );
    assert.deepStrictEqual(diff, { added: [], removed: [], changed: [] });
  });
});

describe("cbomCsv() columns (review)", () => {
  it("names the owning component, the algorithm family and each use's function", () => {
    const aes = {
      ...algorithm("AES-256-GCM", "2.16.840.1.101.3.4.1.46", [], {
        algorithmProperties: {
          algorithmFamily: "AES",
          cryptoFunctions: ["encrypt", "decrypt"],
        },
      }),
      evidence: {
        occurrences: [
          {
            location: "src/a.js",
            line: 4,
            additionalContext: "nameSource=literal; cryptoFunction=encrypt",
          },
          { line: 9 },
        ],
      },
    };
    const csv = cbomCsv({
      components: [
        {
          type: "library",
          name: "shop-api",
          version: "2.1.0",
          "bom-ref": "pkg:npm/shop-api@2.1.0",
        },
        aes,
      ],
      dependencies: [
        { ref: "pkg:npm/shop-api@2.1.0", dependsOn: [aes["bom-ref"]] },
      ],
    });
    const lines = csv.trim().split("\n");
    assert.strictEqual(
      lines[1],
      "shop-api,2.1.0,AES,2.16.840.1.101.3.4.1.46,encrypt,,src/a.js:4,",
    );
    assert.strictEqual(
      lines[2],
      "shop-api,2.1.0,AES,2.16.840.1.101.3.4.1.46,encrypt;decrypt,,,",
    );
    assert.ok(!csv.includes("undefined"));
  });

  it("names the algorithm a key refers to", () => {
    const rsa = algorithm("RSA-2048", "1.2.840.113549.1.1.1");
    const csv = cbomCsv({
      components: [
        rsa,
        {
          type: "cryptographic-asset",
          name: "server.key",
          cryptoProperties: {
            assetType: "related-crypto-material",
            relatedCryptoMaterialProperties: {
              type: "private-key",
              algorithmRef: rsa["bom-ref"],
              size: 2048,
            },
          },
        },
      ],
    });
    assert.ok(csv.includes("server.key,,RSA-2048,,,2048,,"));
  });
});

describe("renderMarkdownReport() escaping and filters (review)", () => {
  it("escapes BOM text, honours minSeverity and groups cbom-pqc by action", async () => {
    const { renderMarkdownReport } = await import("../audit/reporters.js");
    const report = {
      results: [
        {
          source: "# evil\n## [x](javascript:alert(1))",
          findings: [
            {
              ruleId: "PQC-001",
              category: "cbom-pqc",
              severity: "medium",
              message: "<img src=x onerror=alert(1)> [click](https://e) `x`",
              location: { bomRef: "crypto/algorithm/`x`@1" },
            },
            {
              ruleId: "PQC-007",
              category: "cbom-pqc",
              severity: "medium",
              message: "old cert",
            },
            {
              ruleId: "PQC-099",
              category: "cbom-pqc",
              severity: "medium",
              message: "future rule",
            },
            {
              ruleId: "CBS-001",
              category: "cbom-security",
              severity: "low",
              message: "low finding",
            },
          ],
        },
      ],
    };
    const text = renderMarkdownReport(report, { minSeverity: "medium" });
    assert.ok(text.includes("## `# evil ## [x](javascript:alert(1))`"));
    assert.ok(
      text.includes(
        "&lt;img src=x onerror=alert\\(1\\)&gt; \\[click\\]\\(https://e\\) \\`x\\`",
      ),
    );
    assert.ok(text.includes("`crypto/algorithm/x@1`"));
    assert.ok(!text.includes("<img"));
    assert.ok(!text.includes("low finding"), "below minSeverity");
    assert.ok(text.includes("Findings below medium severity are not shown."));
    const tlsAt = text.indexOf(
      "#### 2. TLS 1.3 with hybrid key establishment (1)",
    );
    const resignAt = text.indexOf(
      "#### 4. Re-issue certificates and re-sign software (1)",
    );
    const otherAt = text.indexOf("#### Other migration findings (1)");
    assert.ok(tlsAt > 0 && resignAt > tlsAt && otherAt > resignAt);
  });

  it("names the target of a predictive report", async () => {
    const { renderAuditReport } = await import("../audit/reporters.js");
    const text = renderAuditReport("markdown", {
      results: [
        {
          target: { purl: "pkg:npm/left-pad@1.0.0" },
          findings: [
            { ruleId: "X", severity: "high", message: "m", category: "ci" },
          ],
        },
      ],
    });
    assert.ok(text.includes("## `pkg:npm/left-pad@1.0.0`"));
    assert.ok(text.includes("Policy profile: nist-ir-8547 (default)"));
  });
});

describe("pqcMigrationGroups() with a foreign CBOM root (#5058)", () => {
  const group = (bom, id) =>
    pqcMigrationGroups(bom).find((entry) => entry.id === id);
  const mldsaRoot = (signatureRef) => ({
    type: "cryptographic-asset",
    name: "ML-DSA root",
    "bom-ref": "certificate/ml-dsa-root",
    cryptoProperties: {
      assetType: "certificate",
      certificateProperties: {
        subjectName: "CN=ML-DSA root",
        issuerName: "CN=ML-DSA root",
        notValidAfter: "2040-01-01T00:00:00Z",
        certificateExtensions: [
          {
            commonExtensionName: "basicConstraints",
            commonExtensionValue: "critical, CA:TRUE",
          },
        ],
        relatedCryptographicAssets: [{ type: "algorithm", ref: signatureRef }],
      },
    },
  });

  it("does not list an ML-DSA-signed root among the CAs to re-issue", () => {
    const mldsa = algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18");
    const bom = {
      components: [mldsa, mldsaRoot(mldsa["bom-ref"])],
    };
    assert.strictEqual(group(bom, "ca").items.length, 0);
    assert.strictEqual(group(bom, "resign").items.length, 0);
    // The classified copy carries the derived OID, and the input is
    // untouched.
    const classified = classifyBomForPqcView(bom);
    const classifiedRoot = classified.components.find(
      (component) => component["bom-ref"] === "certificate/ml-dsa-root",
    );
    assert.strictEqual(
      classifiedRoot.properties.find(
        (property) => property.name === "cdx:crypto:signatureAlgorithmOid",
      )?.value,
      "2.16.840.1.101.3.4.3.18",
    );
    assert.strictEqual(
      classifiedRoot.properties.find(
        (property) => property.name === "cdx:crypto:certRole",
      )?.value,
      "root",
    );
    assert.strictEqual(bom.components[1].properties, undefined);
    // A classically signed root described the same way stays listed.
    const ecdsa = algorithm("ECDSA-P384", "1.2.840.10045.4.3.3");
    const classicalBom = {
      components: [ecdsa, mldsaRoot(ecdsa["bom-ref"])],
    };
    assert.deepStrictEqual(
      group(classicalBom, "ca").items.map((entry) => entry.name),
      ["ML-DSA root"],
    );
  });

  it("reads the OID from a crypto/algorithm ref with no algorithm component", () => {
    const bom = {
      components: [
        mldsaRoot("crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18"),
      ],
    };
    assert.strictEqual(group(bom, "ca").items.length, 0);
    assert.strictEqual(group(bom, "resign").items.length, 0);
  });
});

describe("pqcMigrationGroups() certificates the tables cannot assess (#5089)", () => {
  const fixturePath = join(
    dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "test",
    "data",
    "cbom-mtc-unsigned.cdx.json",
  );
  const group = (bom, id) =>
    pqcMigrationGroups(bom).find((entry) => entry.id === id);

  it("files the fixture certificates by what their signature is", () => {
    const bom = JSON.parse(readFileSync(fixturePath, "utf-8"));
    const groups = pqcMigrationGroups(bom);
    // The new group is appended, so the numbering of the advisory actions
    // does not move.
    assert.deepStrictEqual(
      groups.map((g) => g.id),
      ["inventory", "tls", "ca", "resign", "update", "triage", "unassessed"],
    );
    const unassessed = group(bom, "unassessed");
    // The Merkle tree proof and the unknown OID are signatures no table
    // classifies; the note of the unsigned certificate says it carries no
    // signature.
    assert.deepStrictEqual(
      unassessed.items.map((entry) => [entry.name, entry.note]),
      [
        ["mtc-ca", "signature algorithm the algorithm tables cannot classify"],
        [
          "site.example (simulated)",
          "signature algorithm the algorithm tables cannot classify",
        ],
        [
          "unsigned-server.example",
          "certificate that states it carries no signature",
        ],
      ],
    );
    // The classical-signed certificates stay in the ca group; the
    // unassessed ones are not told to re-issue.
    const ca = group(bom, "ca");
    assert.deepStrictEqual(
      ca.items.map((entry) => entry.name),
      ["hybrid-control.example", "classical-leaf.example"],
    );
    assert.ok(
      !group(bom, "resign").items.some((entry) => entry.name === "mtc-ca"),
      "an unassessed certificate carries no re-issue step",
    );
  });

  it("files the two certificates of the reported CBOM as unassessed", () => {
    // The reduced CBOM from cdxgen/cdxgen#5088, as the reporter posted it:
    // an unsigned Merkle tree CA with no signature algorithm, and a site
    // certificate signed by id-alg-mtcProof.
    const bom = JSON.parse(
      readFileSync(
        join(dirname(fixturePath), "cbom-mtc-reported.cdx.json"),
        "utf-8",
      ),
    );
    assert.strictEqual(group(bom, "ca").items.length, 0);
    assert.strictEqual(group(bom, "resign").items.length, 0);
    assert.deepStrictEqual(
      group(bom, "unassessed").items.map((entry) => [entry.ref, entry.note]),
      [
        [
          "certificate/mtc-ca",
          "the BOM names no signature algorithm for this certificate",
        ],
        [
          "certificate/mtc-site",
          "signature algorithm the algorithm tables cannot classify",
        ],
      ],
    );
  });

  it("lists a post-quantum-signed certificate with a classical key in ca", () => {
    // The variant of the fixture the review checked: an ML-DSA signature
    // over an RSA public key. The signature needs no re-issue, the key
    // does, so the certificate is listed for the key and its key pair for
    // the re-sign.
    const bom = {
      components: [
        algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18"),
        algorithm("RSA-2048", "1.2.840.113549.1.1.1"),
        {
          type: "cryptographic-asset",
          name: "RSA-2048 public key",
          "bom-ref": "crypto/key/rsa@1.2.840.113549.1.1.1",
          cryptoProperties: {
            assetType: "related-crypto-material",
            oid: "1.2.840.113549.1.1.1",
            relatedCryptoMaterialProperties: {
              type: "public-key",
              algorithmRef: "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1",
            },
          },
        },
        {
          type: "cryptographic-asset",
          name: "mixed-signer.example",
          "bom-ref": "certificate/mixed-signer",
          cryptoProperties: {
            assetType: "certificate",
            certificateProperties: {
              notValidAfter: "2038-06-01T00:00:00Z",
            },
          },
          properties: [
            prop("cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"),
            prop("cdx:crypto:signatureAlgorithmOid", "2.16.840.1.101.3.4.3.18"),
          ],
        },
      ],
    };
    const ca = group(bom, "ca");
    assert.deepStrictEqual(
      ca.items.map((entry) => [entry.name, entry.note]),
      [
        [
          "mixed-signer.example",
          "certificate to re-key with a post-quantum key",
        ],
      ],
    );
    // The certificate itself has no validity entry, and its key pair does.
    const resign = group(bom, "resign");
    assert.deepStrictEqual(
      resign.items.map((entry) => entry.name),
      ["RSA-2048 public key"],
    );
    assert.strictEqual(group(bom, "unassessed").items.length, 0);
  });

  it("lists a certificate that outlives the next NIST change for its curve", () => {
    const certificateOn = (curve, notValidAfter) => ({
      components: [
        {
          type: "cryptographic-asset",
          name: `ECDSA-${curve}`,
          "bom-ref": `crypto/public-key/${curve}`,
          cryptoProperties: {
            assetType: "related-crypto-material",
            relatedCryptoMaterialProperties: { type: "public-key" },
          },
        },
        {
          type: "cryptographic-asset",
          name: "leaf",
          "bom-ref": "certificate/leaf",
          cryptoProperties: {
            assetType: "certificate",
            certificateProperties: {
              ...(notValidAfter ? { notValidAfter } : {}),
              relatedCryptographicAssets: [
                { type: "publicKey", ref: `crypto/public-key/${curve}` },
              ],
            },
          },
          properties: [
            prop("cdx:crypto:publicKeyAlgorithmOid", "1.2.840.10045.2.1"),
            prop("cdx:crypto:signatureAlgorithmOid", "1.2.840.10045.4.3.2"),
          ],
        },
      ],
    });
    const noteOf = (curve, notValidAfter) =>
      group(certificateOn(curve, notValidAfter), "resign").items.find(
        (entry) => entry.name === "leaf",
      )?.note;
    const renew = (day) =>
      `validity to renew: the NIST status changes on ${day}`;
    for (const [curve, end, expected] of [
      ["P256", "2027-12-31T23:59:59Z", undefined],
      ["P256", "2028-01-01T00:00:00Z", renew("2028-01-01")],
      ["P384", "2028-06-01T00:00:00Z", undefined],
      ["P384", "2029-01-01T00:00:00Z", renew("2029-01-01")],
      ["P384", "2028-12-31", undefined],
      // A date alone ends with that day in UTC, and a time without a zone or
      // in another format is not a date the rules read either.
      ["P256", "2027-12-31", undefined],
      ["P256", "2028-01-01", renew("2028-01-01")],
      ["P256", "2027-12-31T23:30:00-05:00", renew("2028-01-01")],
      ["P256", "2027-12-31T10:00:00", renew("2028-01-01")],
      ["P192", "2026-12-29T00:00:00Z", undefined],
      [
        "P192",
        "2027-06-01T00:00:00Z",
        "key or issuer key to replace: NIST disallows it for new protection",
      ],
      ["P384", undefined, renew("2029-01-01")],
      ["P384", "not a date", renew("2029-01-01")],
    ]) {
      assert.strictEqual(noteOf(curve, end), expected, `${curve} ${end}`);
    }
  });

  it("keeps a classical-signed certificate in ca (control)", () => {
    const bom = {
      components: [
        {
          type: "cryptographic-asset",
          name: "rsa-root",
          "bom-ref": "certificate/rsa-root",
          cryptoProperties: {
            assetType: "certificate",
            certificateProperties: {
              notValidAfter: "2038-06-01T00:00:00Z",
            },
          },
          properties: [
            prop("cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"),
            prop("cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"),
          ],
        },
      ],
    };
    assert.deepStrictEqual(
      group(bom, "ca").items.map((entry) => entry.name),
      ["rsa-root"],
    );
    assert.ok(
      group(bom, "resign").items.some((entry) => entry.name === "rsa-root"),
    );
    assert.strictEqual(group(bom, "unassessed").items.length, 0);
  });

  it("files a certificate with no signature OID at all as unassessed", () => {
    const bom = {
      components: [
        {
          type: "cryptographic-asset",
          name: "opaque-cert",
          "bom-ref": "certificate/opaque",
          cryptoProperties: {
            assetType: "certificate",
            certificateProperties: {
              notValidAfter: "2038-06-01T00:00:00Z",
            },
          },
          properties: [
            prop("cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"),
          ],
        },
      ],
    };
    assert.deepStrictEqual(
      group(bom, "unassessed").items.map((entry) => entry.note),
      ["the BOM names no signature algorithm for this certificate"],
    );
    assert.strictEqual(group(bom, "ca").items.length, 0);
  });
});

describe("stated TLS groups in the migration view and diff", () => {
  const protocol = (type, protocolProperties) => ({
    type: "cryptographic-asset",
    name: type,
    "bom-ref": `crypto/protocol/${type}`,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type, ...protocolProperties },
    },
  });
  const suite = (extra) => ({
    cipherSuites: [{ name: "TLS_AES_256_GCM_SHA384", ...extra }],
  });
  const facts = (before, after) =>
    diffCboms(
      classifyBomForPqcView({ components: [before] }),
      classifyBomForPqcView({ components: [after] }),
    ).changed.flatMap((entry) => entry.changes.map((change) => change.fact));
  const items = (components, id) =>
    pqcMigrationGroups(classifyBomForPqcView({ components })).find(
      (group) => group.id === id,
    ).items;

  it("lists a protocol whose stated groups are classical under the TLS action", () => {
    for (const type of ["tls", "dtls", "quic"]) {
      const listed = items(
        [protocol(type, suite({ tlsGroups: ["x25519"] }))],
        "tls",
      );
      assert.strictEqual(listed.length, 1, type);
    }
    assert.deepStrictEqual(
      items([protocol("tls", suite({ tlsGroups: ["X25519MLKEM768"] }))], "tls"),
      [],
    );
  });

  it("counts a stated group's component as reached from TLS", () => {
    assert.deepStrictEqual(
      items(
        [protocol("quic", suite({ tlsGroups: ["x25519"] })), x25519()],
        "triage",
      ),
      [],
    );
  });

  it("reports changed groups, signature schemes, suites and IKEv2 groups", () => {
    const tls = (extra) => protocol("tls", suite(extra));
    assert.deepStrictEqual(
      facts(
        tls({ tlsGroups: ["X25519MLKEM768"] }),
        tls({ tlsGroups: ["x25519"] }),
      ),
      ["statedGroups"],
    );
    assert.deepStrictEqual(
      facts(
        tls({ tlsSignatureSchemes: ["mldsa65"] }),
        tls({ tlsSignatureSchemes: ["ed25519"] }),
      ),
      ["signatureSchemes"],
    );
    assert.deepStrictEqual(
      facts(tls({}), tls({ name: "TLS_AES_128_GCM_SHA256" })),
      ["cipherSuites"],
    );
    const ike = (group) =>
      protocol("ike", { ikev2TransformTypes: { ke: [{ group }] } });
    assert.deepStrictEqual(facts(ike(14), ike(31)), ["ikev2Groups"]);
    assert.deepStrictEqual(facts(tls({}), tls({})), []);
  });

  it("matches a key by its algorithm in the 1.x and the 2.0 form", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    for (const file of [
      "cbom-cert-related-assets.json",
      "tracebom-chain/bom.json",
    ]) {
      const bom = JSON.parse(
        readFileSync(join(here, "../../test/data", file), "utf-8"),
      );
      const { internalBom } = loadBomForAnalysis(
        renderCycloneDx20(structuredClone(bom)),
      );
      const diff = diffCboms(
        classifyBomForPqcView(bom),
        classifyBomForPqcView(internalBom),
      );
      assert.deepStrictEqual(
        [diff.added, diff.removed, diff.changed],
        [[], [], []],
        file,
      );
    }
  });

  it("matches an algorithm by its curve in any spelling", () => {
    const bom = (algorithmProperties) => ({
      components: [
        {
          type: "cryptographic-asset",
          name: "ECDSA",
          "bom-ref": "ecdsa",
          cryptoProperties: {
            assetType: "algorithm",
            algorithmProperties: {
              primitive: "signature",
              ...algorithmProperties,
            },
          },
        },
      ],
    });
    const p256 = bom({ ellipticCurve: "nist/P-256" });
    for (const same of [
      { curve: "secp256r1" },
      { curve: "P-256" },
      { ellipticCurve: "secg/secp256r1" },
      { ellipticCurve: "x962/prime256v1" },
    ]) {
      const diff = diffCboms(p256, bom(same));
      assert.deepStrictEqual(
        [diff.added, diff.removed, diff.changed],
        [[], [], []],
        JSON.stringify(same),
      );
    }
    const other = diffCboms(p256, bom({ curve: "secp384r1" }));
    assert.strictEqual(other.added.length, 1);
    assert.strictEqual(other.removed.length, 1);
  });

  it("names the algorithm of a key in the CSV in either form", () => {
    const key = (material) => ({
      type: "cryptographic-asset",
      name: "signing-key",
      "bom-ref": "key",
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: { type: "public-key", ...material },
      },
    });
    const ref = x25519()["bom-ref"];
    const csv = (material) =>
      cbomCsv({ components: [x25519(), key(material)] });
    const related = csv({
      relatedCryptographicAssets: [{ type: "algorithm", ref }],
    });
    assert.ok(related.includes("signing-key,,x25519,"), related);
    assert.strictEqual(related, csv({ algorithmRef: ref }));
  });
});

describe("certificates that name their signature algorithm in either form", () => {
  const bomWith = (certificateProperties) => ({
    components: [
      {
        type: "cryptographic-asset",
        name: "leaf",
        "bom-ref": "crypto/certificate/leaf",
        cryptoProperties: { assetType: "certificate", certificateProperties },
      },
      {
        type: "cryptographic-asset",
        name: "Vendor-Signature",
        "bom-ref": "crypto/algorithm/vendor",
        cryptoProperties: { assetType: "algorithm" },
      },
    ],
  });
  const deprecated = () =>
    bomWith({ signatureAlgorithmRef: "crypto/algorithm/vendor" });
  const related = () =>
    bomWith({
      relatedCryptographicAssets: [
        { type: "publicKey", ref: "crypto/key" },
        { type: "algorithm", ref: "crypto/algorithm/vendor" },
      ],
    });

  it("exports the same row", () => {
    assert.strictEqual(cbomCsv(related()), cbomCsv(deprecated()));
    assert.match(cbomCsv(related()), /leaf.*Vendor-Signature/);
  });

  it("shows no difference between them", () => {
    const { added, removed, changed } = diffCboms(deprecated(), related());
    assert.deepStrictEqual([added, removed, changed], [[], [], []]);
  });
});
