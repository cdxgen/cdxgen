// A small service module that wraps a session key, signs a release and seals a record.
"use strict";

const assert = require("node:assert");
const crypto = require("node:crypto");

function wrapSessionKey(sessionKey) {
  const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  return crypto.publicEncrypt({ key: publicKey, oaepHash: "sha256" }, sessionKey);
}

function signRelease(manifest) {
  const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return crypto.sign("sha256", manifest, privateKey);
}

function seal(record) {
  const key = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  return Buffer.concat([nonce, cipher.update(record), cipher.final(), cipher.getAuthTag()]);
}

if (require.main === module) {
  assert.strictEqual(wrapSessionKey(crypto.randomBytes(32)).length, 256);
  assert.ok(signRelease(Buffer.from("release 1.0")).length > 0);
  assert.strictEqual(seal(Buffer.from("record")).length, 12 + 6 + 16);
}

module.exports = { wrapSessionKey, signRelease, seal };
