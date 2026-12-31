// The JCA name table's own suite: the digest names carry slashes of their
// own ("SHA-512/256"), so the transformation split must not run first
// (issue 4955).

import { assert, describe, it } from "poku";

import { canonicalAlgorithm } from "./cryptoIdentity.js";
import { jcaAlgorithmContext } from "./jcaAlgorithms.js";

describe("jcaAlgorithmContext()", () => {
  it("resolves the SHA-512/t digests by their whole name", () => {
    // The split-first form resolved these to SHA-512 and the SHA-512/t
    // rows could never match.
    for (const [name, digest] of [
      ["SHA-512/224", "sha-512/224"],
      ["SHA-512/256", "sha-512/256"],
    ]) {
      assert.deepStrictEqual(jcaAlgorithmContext(name), { name: digest });
    }
  });

  it("keeps the digest of a PBKDF2 name as its parameter set", () => {
    for (const [name, parameterSet] of [
      ["PBKDF2WithHmacSHA1", "SHA-1"],
      ["PBKDF2withHmacSHA256", "SHA-256"],
      ["PBKDF2WithHmacSHA512/224", "SHA-512/224"],
      ["PBKDF2WithHmacSHA512/256", "SHA-512/256"],
      ["PBKDF2WithHmacSHA3-256", "SHA3-256"],
      ["PBEWithHmacSHA224", "SHA-224"],
    ]) {
      const context = jcaAlgorithmContext(name);
      assert.deepStrictEqual(context, { name: "PBKDF2", parameterSet }, name);
      const identity = canonicalAlgorithm(context);
      assert.strictEqual(identity.name, `PBKDF2-${parameterSet}`);
      assert.strictEqual(identity.oid, "1.2.840.113549.1.5.12");
    }
    assert.deepStrictEqual(jcaAlgorithmContext("PBKDF2"), { name: "PBKDF2" });
  });

  it("resolves the SHA-512/t digests in every spelling the JDK accepts", () => {
    // The Standard Names document lists "SHA-512/224" and "SHA-512/256" in
    // the MessageDigest table and notes that standard names are not
    // case-sensitive, and the JDK provider registers "SHA512/224" and
    // "SHA512/256" as their aliases
    // (sun/security/util/KnownOIDs.java, the SHA_512$224 and SHA_512$256
    // entries). A lower-case or dash-less spelling missed the table row and
    // fell through to the transformation split, whose base resolved to
    // plain SHA-512, so the BOM carried the SHA-512 OID for code that
    // computes SHA-512/256. The OIDs are the registry rows for
    // sha-512/224 and sha-512/256, and the control's is sha-512's.
    for (const [name, digest, oid] of [
      ["sha-512/224", "sha-512/224", "2.16.840.1.101.3.4.2.5"],
      ["sha-512/256", "sha-512/256", "2.16.840.1.101.3.4.2.6"],
      ["Sha-512/256", "sha-512/256", "2.16.840.1.101.3.4.2.6"],
      ["sha512/224", "sha-512/224", "2.16.840.1.101.3.4.2.5"],
      ["sha512/256", "sha-512/256", "2.16.840.1.101.3.4.2.6"],
      ["SHA512/224", "sha-512/224", "2.16.840.1.101.3.4.2.5"],
    ]) {
      assert.deepStrictEqual(jcaAlgorithmContext(name), { name: digest });
      assert.strictEqual(
        canonicalAlgorithm({ name, ...jcaAlgorithmContext(name) })?.oid,
        oid,
        `${name} resolves to the ${digest} OID`,
      );
    }
    // The plain SHA-512 spellings keep resolving to SHA-512.
    for (const name of ["sha-512", "SHA512"]) {
      assert.deepStrictEqual(jcaAlgorithmContext(name), { name: "sha-512" });
      assert.strictEqual(
        canonicalAlgorithm({ name, ...jcaAlgorithmContext(name) })?.oid,
        "2.16.840.1.101.3.4.2.3",
        `${name} still resolves to the SHA-512 OID`,
      );
    }
  });

  it("resolves the SHA-512/t signature spellings to their RSA schemes", () => {
    // The Standard Names document lists "SHA512/224withRSA" and
    // "SHA512/256withRSA"; the digest part of the name carries a slash of
    // its own, so the "<digest>with<family>" match has to read it whole.
    // A match that stops at the first slash misses both and falls
    // through to the transformation split, which resolves the base
    // "SHA512" to a plain SHA-512 digest. The scheme names are the
    // registry rows of data/crypto-oid.json.
    for (const [name, scheme, oid] of [
      [
        "SHA512/224withRSA",
        "sha512-224WithRSAEncryption",
        "1.2.840.113549.1.1.15",
      ],
      [
        "SHA512/256withRSA",
        "sha512-256WithRSAEncryption",
        "1.2.840.113549.1.1.16",
      ],
    ]) {
      assert.deepStrictEqual(jcaAlgorithmContext(name), { name: scheme });
      assert.strictEqual(
        canonicalAlgorithm({ name, ...jcaAlgorithmContext(name) })?.oid,
        oid,
        `${name} resolves to the ${scheme} OID`,
      );
    }
  });

  it("still splits a Cipher transformation on its slashes", () => {
    assert.deepStrictEqual(
      jcaAlgorithmContext("AES/ECB/PKCS5Padding"),
      jcaAlgorithmContext("AES"),
    );
    assert.deepStrictEqual(
      jcaAlgorithmContext("DESede/CBC/PKCS5Padding"),
      jcaAlgorithmContext("DESede"),
    );
    // The padding carries a digest name with a slash of its own; the
    // transformation still resolves by its base.
    assert.deepStrictEqual(
      jcaAlgorithmContext("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"),
      jcaAlgorithmContext("RSA"),
    );
  });

  it("resolves the signature scheme spellings", () => {
    assert.deepStrictEqual(jcaAlgorithmContext("SHA256withRSA"), {
      name: "sha256WithRSAEncryption",
    });
    assert.deepStrictEqual(jcaAlgorithmContext("SHA256withECDSA"), {
      name: "ecdsaWithSHA256",
    });
  });

  it("resolves SHA1withRSA to the PKCS 1 identity certificates and JavaScript use", () => {
    for (const name of ["SHA1withRSA", "SHAwithRSA", "SHA-1withRSA"]) {
      const context = jcaAlgorithmContext(name);
      assert.deepStrictEqual(context, { name: "sha1-with-rsa-signature" });
      assert.strictEqual(
        canonicalAlgorithm(context)?.bomRef,
        "crypto/algorithm/SHA1-RSA@1.2.840.113549.1.1.5",
      );
    }
  });

  it("resolves the provider RSASSA-PSS spellings to the PSS scheme", () => {
    for (const name of ["SHA256withRSA/PSS", "SHA512withRSAandMGF1"]) {
      assert.deepStrictEqual(jcaAlgorithmContext(name), {
        oid: "1.2.840.113549.1.1.10",
      });
    }
  });
});
