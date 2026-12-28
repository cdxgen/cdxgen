"use strict";

const crypto = require("node:crypto");

const { subtle } = require("node:crypto");

async function seal(key, iv, data) {
  return subtle.encrypt({ name: "AES-GCM", iv }, key, data);
}

function stream(key, iv) {
  return crypto.createCipheriv("aes-256-ctr", key, iv);
}

function legacy(key) {
  return crypto.createCipheriv("des-ecb", key, null);
}

async function derive(key, salt, info, hash) {
  return subtle.deriveBits({ name: "HKDF", hash, salt, info }, key, 256);
}

async function unwrap(wrapped, kek) {
  return subtle.unwrapKey(
    "raw",
    wrapped,
    kek,
    "AES-KW",
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

async function sealWithNewKey(iv, data) {
  const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
  ]);
  return subtle.encrypt({ name: "AES-GCM", iv }, key, data);
}

function typo(data) {
  return crypto.createHash("sha265").update(data).digest("hex");
}

module.exports = { derive, legacy, seal, sealWithNewKey, stream, typo, unwrap };
