// The JCA name table's own suite: the digest names carry slashes of their
// own ("SHA-512/256"), so the transformation split must not run first
// (issue 4955).

import { assert, describe, it } from "poku";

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
    assert.deepStrictEqual(
      jcaAlgorithmContext("SHA256withRSA"),
      { name: "sha256WithRSAEncryption" },
    );
    assert.deepStrictEqual(
      jcaAlgorithmContext("SHA256withECDSA"),
      { name: "ecdsaWithSHA256" },
    );
  });
});
