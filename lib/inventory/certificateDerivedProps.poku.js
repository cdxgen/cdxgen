import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  applyDerivedCertificateProperties,
  derivedCertificateFacts,
  effectiveCertificateProperty,
} from "./certificateDerivedProps.js";
import { isPostQuantumAlgorithmOid } from "./cryptoIdentity.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturePath = join(
  __dirname,
  "..",
  "..",
  "test",
  "data",
  "cbom-cert-related-assets.json",
);
const loadFixture = () => JSON.parse(readFileSync(fixturePath, "utf-8"));
const byRef = (bom) =>
  new Map(
    bom.components
      .filter((component) => component["bom-ref"])
      .map((component) => [component["bom-ref"], component]),
  );
const certificate = (bom, ref) =>
  bom.components.find((component) => component["bom-ref"] === ref);
const rootFacts = (bom) =>
  derivedCertificateFacts(certificate(bom, "certificate/root"), byRef(bom));
const mutateRoot = (mutate) => {
  const bom = loadFixture();
  mutate(certificate(bom, "certificate/root"), bom);
  return bom;
};
const certProps = (component) =>
  component.cryptoProperties.certificateProperties;
const basicConstraints = (component) =>
  certProps(component).certificateExtensions[0];

describe("derivedCertificateFacts() public key OID (#5058)", () => {
  it("keeps the EC public key OID when the public key states its own OID", () => {
    // The public key's algorithmRef names the ECDSA signature algorithm,
    // whose OID is 1.2.840.10045.4.3.3. The stated key OID wins, so the
    // two OIDs are not conflated.
    const bom = loadFixture();
    assert.strictEqual(
      rootFacts(bom).publicKeyAlgorithmOid,
      "1.2.840.10045.2.1",
    );
    assert.strictEqual(
      rootFacts(bom).signatureAlgorithmOid,
      "1.2.840.10045.4.3.3",
    );
  });

  it("follows algorithmRef one hop when the public key carries no OID", () => {
    const bom = loadFixture();
    for (const component of bom.components) {
      if (component["bom-ref"]?.startsWith("public-key/")) {
        delete component.cryptoProperties.oid;
      }
    }
    // The hop yields the algorithm family OID of the component the
    // algorithmRef names, here the ECDSA signature OID. It classifies as
    // classical, which is what the certificate rules need.
    assert.strictEqual(
      rootFacts(bom).publicKeyAlgorithmOid,
      "1.2.840.10045.4.3.3",
    );
    assert.strictEqual(
      derivedCertificateFacts(certificate(bom, "certificate/leaf"), byRef(bom))
        .publicKeyAlgorithmOid,
      "1.2.840.10045.4.3.3",
    );
  });

  it("reads the algorithm of a key from relatedCryptographicAssets", () => {
    const bom = loadFixture();
    for (const component of bom.components) {
      if (component["bom-ref"]?.startsWith("public-key/")) {
        delete component.cryptoProperties.oid;
        const material =
          component.cryptoProperties.relatedCryptoMaterialProperties;
        material.relatedCryptographicAssets = [
          { type: "algorithm", ref: material.algorithmRef },
        ];
        delete material.algorithmRef;
      }
    }
    assert.strictEqual(
      rootFacts(bom).publicKeyAlgorithmOid,
      "1.2.840.10045.4.3.3",
    );
  });

  it("reads a post-quantum OID when the algorithmRef target is post-quantum", () => {
    const bom = loadFixture();
    for (const component of bom.components) {
      if (component["bom-ref"]?.startsWith("public-key/")) {
        delete component.cryptoProperties.oid;
      }
      if (component["bom-ref"] === "algorithm/ECDSA-P-384-SHA-384") {
        component.cryptoProperties.oid = "2.16.840.1.101.3.4.3.18";
      }
    }
    const oid = rootFacts(bom).publicKeyAlgorithmOid;
    assert.strictEqual(oid, "2.16.840.1.101.3.4.3.18");
    assert.strictEqual(isPostQuantumAlgorithmOid(oid), true);
  });
});

describe("derivedCertificateFacts() signature OID hop", () => {
  const ML_DSA_87_REF = "crypto/algorithm/ml_dsa_87@2.16.840.1.101.3.4.3.18";
  const classicalCertWithMaterialAlgorithmRef = () => ({
    components: [
      {
        "bom-ref": "certificate/root",
        type: "cryptographic-asset",
        name: "root",
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            subjectName: "CN=Root",
            issuerName: "CN=Root",
            certificateExtensions: [
              {
                commonExtensionName: "basicConstraints",
                commonExtensionValue: "critical, CA:TRUE",
              },
            ],
            relatedCryptographicAssets: [
              {
                type: "algorithm",
                ref: "crypto/related-crypto-material/key/root",
              },
              {
                type: "publicKey",
                ref: "crypto/related-crypto-material/key/root",
              },
            ],
          },
        },
        properties: [],
      },
      {
        "bom-ref": "crypto/related-crypto-material/key/root",
        type: "cryptographic-asset",
        name: "root key",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "public-key",
            algorithmRef: ML_DSA_87_REF,
          },
        },
        properties: [],
      },
    ],
  });

  it("does not borrow a signature OID through a crypto-material target's algorithmRef", () => {
    const bom = classicalCertWithMaterialAlgorithmRef();
    // Even when the hop target is present as an algorithm component with
    // the ML-DSA OID, the crypto-material target supplies no signature OID.
    bom.components.push({
      "bom-ref": ML_DSA_87_REF,
      type: "cryptographic-asset",
      name: "ML-DSA-87",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "2.16.840.1.101.3.4.3.18",
      },
      properties: [],
    });
    const facts = derivedCertificateFacts(
      certificate(bom, "certificate/root"),
      byRef(bom),
    );
    assert.strictEqual(facts.signatureAlgorithmOid, undefined);
    // The public-key side keeps its hop: the key's own algorithm is ML-DSA.
    assert.strictEqual(facts.publicKeyAlgorithmOid, "2.16.840.1.101.3.4.3.18");
    applyDerivedCertificateProperties(bom);
    assert.ok(
      !certificate(bom, "certificate/root").properties.some(
        (property) => property.name === "cdx:crypto:signatureAlgorithmOid",
      ),
      "no ML-DSA signature OID is stamped on the classical certificate",
    );
  });

  it("still resolves a signature OID from an algorithm-typed target, hop included", () => {
    const bom = classicalCertWithMaterialAlgorithmRef();
    const cert = certificate(bom, "certificate/root");
    cert.cryptoProperties.certificateProperties.relatedCryptographicAssets = [
      { type: "algorithm", ref: "algorithm/ECDSA-P-384-SHA-384" },
    ];
    bom.components.push({
      "bom-ref": "algorithm/ECDSA-P-384-SHA-384",
      type: "cryptographic-asset",
      name: "ECDSA-P-384-SHA-384",
      cryptoProperties: {
        assetType: "algorithm",
        relatedCryptoMaterialProperties: {
          algorithmRef: "algorithm/ECDSA",
        },
      },
      properties: [],
    });
    bom.components.push({
      "bom-ref": "algorithm/ECDSA",
      type: "cryptographic-asset",
      name: "ECDSA",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.2.840.10045.4.3.3",
      },
      properties: [],
    });
    assert.strictEqual(
      derivedCertificateFacts(cert, byRef(bom)).signatureAlgorithmOid,
      "1.2.840.10045.4.3.3",
    );
  });
});

describe("derivedCertificateFacts() cert role (#5058)", () => {
  it("reads a semicolon separated CA:TRUE value", () => {
    const bom = mutateRoot((root) => {
      basicConstraints(root).commonExtensionValue = "critical; CA:TRUE";
    });
    assert.strictEqual(rootFacts(bom).certRole, "root");
  });

  it("reads a spaced CA : TRUE and CA : FALSE value", () => {
    const ca = mutateRoot((root) => {
      basicConstraints(root).commonExtensionValue = "critical, CA : TRUE";
    });
    assert.strictEqual(rootFacts(ca).certRole, "root");
    const leaf = mutateRoot((root) => {
      basicConstraints(root).commonExtensionValue = "critical; CA : FALSE";
    });
    assert.strictEqual(rootFacts(leaf).certRole, "leaf");
  });

  it("accepts the basicConstraints OID as the extension name", () => {
    const custom = mutateRoot((root) => {
      const extension = basicConstraints(root);
      delete extension.commonExtensionName;
      extension.customExtensionName = "2.5.29.19";
    });
    assert.strictEqual(rootFacts(custom).certRole, "root");
    const common = mutateRoot((root) => {
      basicConstraints(root).commonExtensionName = "2.5.29.19";
    });
    assert.strictEqual(rootFacts(common).certRole, "root");
  });

  it("falls through to isCA when the extension states no CA token", () => {
    const rootBom = mutateRoot((root) => {
      basicConstraints(root).commonExtensionValue = "critical, pathlen:0";
      root.properties = [{ name: "cdx:crypto:isCA", value: "  true  " }];
    });
    assert.strictEqual(rootFacts(rootBom).certRole, "root");

    const intermediateBom = mutateRoot((root) => {
      basicConstraints(root).commonExtensionValue = "critical, pathlen:0";
      certProps(root).issuerName = "CN=Another CA";
      root.properties = [{ name: "cdx:crypto:isCA", value: "true" }];
    });
    assert.strictEqual(rootFacts(intermediateBom).certRole, "intermediate");

    const leafBom = mutateRoot((root) => {
      basicConstraints(root).commonExtensionValue = "critical, pathlen:0";
      root.properties = [{ name: "cdx:crypto:isCA", value: " false " }];
    });
    assert.strictEqual(rootFacts(leafBom).certRole, "leaf");
  });

  it("recognizes a self-issued DN spelled with different case, spacing and RDN order", () => {
    const spaced = mutateRoot((root) => {
      const props = certProps(root);
      props.subjectName = "CN = Synthetic root CA , O = Synthetic";
      props.issuerName = "o=synthetic,cn=synthetic root ca";
    });
    assert.strictEqual(rootFacts(spaced).certRole, "root");

    const reordered = mutateRoot((root) => {
      const props = certProps(root);
      props.subjectName = "CN=Synthetic root CA, O=Synthetic";
      props.issuerName = "O=Synthetic, CN=Synthetic root CA";
    });
    assert.strictEqual(rootFacts(reordered).certRole, "root");
  });

  it("does not split an escaped comma in a DN value", () => {
    const bom = mutateRoot((root) => {
      const props = certProps(root);
      props.subjectName = "CN=Smith\\, John, O=Example";
      props.issuerName = "O=Example, CN=Smith\\, John";
    });
    assert.strictEqual(rootFacts(bom).certRole, "root");
  });
});

describe("effectiveCertificateProperty() stated values (#5058)", () => {
  it("takes the first non-blank entry of a repeated OID property", () => {
    const bom = mutateRoot((root) => {
      root.properties = [
        { name: "cdx:crypto:signatureAlgorithmOid", value: "" },
        {
          name: "cdx:crypto:signatureAlgorithmOid",
          value: "2.16.840.1.101.3.4.3.18",
        },
      ];
    });
    const root = certificate(bom, "certificate/root");
    assert.strictEqual(
      effectiveCertificateProperty(
        root,
        "cdx:crypto:signatureAlgorithmOid",
        byRef(bom),
      ),
      "2.16.840.1.101.3.4.3.18",
    );
    applyDerivedCertificateProperties(bom);
    assert.deepStrictEqual(
      root.properties
        .filter(
          (property) => property.name === "cdx:crypto:signatureAlgorithmOid",
        )
        .map((property) => property.value),
      ["", "2.16.840.1.101.3.4.3.18"],
      "no derived classical OID is added over the stated post-quantum OID",
    );
  });

  it("normalizes leading zeros in a stated dotted OID", () => {
    const bom = mutateRoot((root) => {
      root.properties = [
        {
          name: "cdx:crypto:signatureAlgorithmOid",
          value: " 02.016.840.1.101.3.4.3.18 ",
        },
      ];
    });
    const root = certificate(bom, "certificate/root");
    const oid = effectiveCertificateProperty(
      root,
      "cdx:crypto:signatureAlgorithmOid",
      byRef(bom),
    );
    assert.strictEqual(oid, "2.16.840.1.101.3.4.3.18");
    assert.strictEqual(isPostQuantumAlgorithmOid(oid), true);
    // The audit materialization rewrites the stated value in place, so
    // rules reading the property directly see the normalized spelling.
    applyDerivedCertificateProperties(bom);
    assert.strictEqual(
      root.properties.find(
        (property) => property.name === "cdx:crypto:signatureAlgorithmOid",
      )?.value,
      "2.16.840.1.101.3.4.3.18",
    );
  });

  it("rewrites a padded OID in place on an algorithm asset too", () => {
    const bom = loadFixture();
    const algorithmComponent = certificate(
      bom,
      "algorithm/ECDSA-P-384-SHA-384",
    );
    algorithmComponent.properties = [
      {
        name: "cdx:crypto:signatureAlgorithmOid",
        value: " 02.016.840.1.101.3.4.3.18 ",
      },
      {
        name: "cdx:crypto:publicKeyAlgorithmOid",
        value: "01.02.00.3",
      },
    ];
    applyDerivedCertificateProperties(bom);
    // Raw-property readers now see the normalized spelling, matching the
    // normalized read used for derivation.
    assert.deepStrictEqual(algorithmComponent.properties, [
      {
        name: "cdx:crypto:signatureAlgorithmOid",
        value: "2.16.840.1.101.3.4.3.18",
      },
      { name: "cdx:crypto:publicKeyAlgorithmOid", value: "1.2.0.3" },
    ]);
  });

  it("keeps a single zero arc and leaves non-OID values verbatim", () => {
    const bom = mutateRoot((root) => {
      root.properties = [
        { name: "cdx:crypto:publicKeyAlgorithmOid", value: "00" },
        { name: "cdx:crypto:signatureAlgorithmOid", value: "ML-DSA-65" },
        { name: "cdx:crypto:certRole", value: " 02 " },
      ];
    });
    const root = certificate(bom, "certificate/root");
    // "00" is not a dotted OID, so its stated value is kept as written.
    assert.strictEqual(
      effectiveCertificateProperty(
        root,
        "cdx:crypto:publicKeyAlgorithmOid",
        byRef(bom),
      ),
      "00",
    );
    assert.strictEqual(
      effectiveCertificateProperty(
        root,
        "cdx:crypto:signatureAlgorithmOid",
        byRef(bom),
      ),
      "ML-DSA-65",
    );
    assert.strictEqual(
      effectiveCertificateProperty(root, "cdx:crypto:certRole", byRef(bom)),
      " 02 ",
    );

    const dotted = mutateRoot((rootComponent) => {
      rootComponent.properties = [
        { name: "cdx:crypto:publicKeyAlgorithmOid", value: "01.02.00.3" },
      ];
    });
    assert.strictEqual(
      effectiveCertificateProperty(
        certificate(dotted, "certificate/root"),
        "cdx:crypto:publicKeyAlgorithmOid",
        byRef(dotted),
      ),
      "1.2.0.3",
    );
  });
});

describe("applyDerivedCertificateProperties() duplicate certificate refs", () => {
  const duplicateRefBom = () => {
    const certificateComponent = (extensionValue, algorithmRef) => ({
      "bom-ref": "certificate/shared",
      type: "cryptographic-asset",
      name: "shared",
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: {
          subjectName: "CN=Shared",
          issuerName: "CN=Shared",
          certificateExtensions: [
            {
              commonExtensionName: "basicConstraints",
              commonExtensionValue: extensionValue,
            },
          ],
          relatedCryptographicAssets: [
            { type: "algorithm", ref: algorithmRef },
          ],
        },
      },
      properties: [],
    });
    return {
      components: [
        certificateComponent("critical, CA:TRUE", "algorithm/ECDSA"),
        certificateComponent("critical, CA:FALSE", "algorithm/ML-DSA"),
        {
          "bom-ref": "algorithm/ECDSA",
          type: "cryptographic-asset",
          name: "ECDSA",
          cryptoProperties: {
            assetType: "algorithm",
            oid: "1.2.840.10045.4.3.3",
          },
          properties: [],
        },
        {
          "bom-ref": "algorithm/ML-DSA",
          type: "cryptographic-asset",
          name: "ML-DSA",
          cryptoProperties: {
            assetType: "algorithm",
            oid: "2.16.840.1.101.3.4.3.18",
          },
          properties: [],
        },
      ],
    };
  };

  it("leaves every certificate sharing a bom-ref unstamped", () => {
    const bom = duplicateRefBom();
    assert.strictEqual(applyDerivedCertificateProperties(bom), 0);
    const [first, second] = bom.components;
    assert.deepStrictEqual(first.properties, []);
    assert.deepStrictEqual(second.properties, []);
  });

  it("stamps the same certificate once the duplicate ref is gone", () => {
    const bom = duplicateRefBom();
    bom.components.splice(1, 1);
    applyDerivedCertificateProperties(bom);
    assert.deepStrictEqual(bom.components[0].properties, [
      { name: "cdx:crypto:certRole", value: "root" },
      {
        name: "cdx:crypto:signatureAlgorithmOid",
        value: "1.2.840.10045.4.3.3",
      },
      // The referenced algorithm asset names the signature
      { name: "cdx:crypto:signatureAlgorithm", value: "ECDSA" },
    ]);
  });
});

describe("derivedCertificateFacts() signature algorithm name (issue 5088)", () => {
  it("names the signature from the referenced algorithm asset, then the tables", () => {
    const bom = loadFixture();
    // The fixture's root references its algorithm asset, whose name names
    // the signature.
    assert.strictEqual(
      rootFacts(bom).signatureAlgorithm,
      "ECDSA-P-384-SHA-384",
    );
    // An asset the tables know but that carries no name still names the
    // signature from the OID table.
    const unnamed = mutateRoot((rootComponent, fixtureBom) => {
      const ref = certProps(rootComponent).relatedCryptographicAssets.find(
        (asset) => asset.type === "algorithm",
      ).ref;
      const asset = fixtureBom.components.find((c) => c["bom-ref"] === ref);
      delete asset.name;
    });
    assert.strictEqual(
      derivedCertificateFacts(
        certificate(unnamed, "certificate/root"),
        byRef(unnamed),
      ).signatureAlgorithm,
      "ECDSA-SHA384",
    );
  });

  it("names a table-known OID from a bare signatureAlgorithmRef", () => {
    const bom = mutateRoot((rootComponent) => {
      delete certProps(rootComponent).relatedCryptographicAssets;
      certProps(rootComponent).signatureAlgorithmRef =
        "crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18";
    });
    const facts = derivedCertificateFacts(
      certificate(bom, "certificate/root"),
      byRef(bom),
    );
    assert.strictEqual(facts.signatureAlgorithmOid, "2.16.840.1.101.3.4.3.18");
    assert.strictEqual(facts.signatureAlgorithm, "ML-DSA-65");
  });

  it("names an unknown OID by its dotted form so the audit can say so", () => {
    const bom = mutateRoot((rootComponent) => {
      delete certProps(rootComponent).relatedCryptographicAssets;
      certProps(rootComponent).signatureAlgorithmRef =
        "crypto/algorithm/x@1.3.6.1.4.1.99999.1";
    });
    const facts = derivedCertificateFacts(
      certificate(bom, "certificate/root"),
      byRef(bom),
    );
    assert.strictEqual(facts.signatureAlgorithmOid, "1.3.6.1.4.1.99999.1");
    assert.strictEqual(facts.signatureAlgorithm, "1.3.6.1.4.1.99999.1");
  });
});
