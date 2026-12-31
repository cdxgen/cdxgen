"use strict";

const crypto = require("node:crypto");

function legacyTag(key, message) {
  return crypto.createHmac("sha1", key).update(message).digest("hex");
}

function tag(key, message) {
  return crypto.createHmac("sha256", key).update(message).digest("hex");
}

function legacyPasswordKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 1300000, 32, "sha1");
}

function passwordKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 210000, 32, "sha512");
}

function shortFingerprint(data) {
  return crypto.createHash("sha224").update(data).digest("hex");
}

function signLegacyRelease(manifest, privateKey) {
  return crypto.createSign("RSA-SHA1").update(manifest).sign(privateKey);
}

module.exports = {
  legacyPasswordKey,
  legacyTag,
  passwordKey,
  shortFingerprint,
  signLegacyRelease,
  tag,
};
