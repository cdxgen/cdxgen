"use strict";

const { generateKeyPairSync } = require("node:crypto");

function deviceKeys() {
  return generateKeyPairSync("ec", { namedCurve: "prime256v1" });
}

function gatewayKeys() {
  return generateKeyPairSync("ec", { namedCurve: "secp384r1" });
}

function smartcardKeys() {
  return generateKeyPairSync("ec", { namedCurve: "sect409k1" });
}

function commitKeys() {
  return generateKeyPairSync("ed25519");
}

function archiveKeys() {
  return generateKeyPairSync("ed448");
}

function sessionKeys() {
  return generateKeyPairSync("x25519");
}

function licenseKeys() {
  return generateKeyPairSync("rsa", { modulusLength: 2048 });
}

module.exports = {
  archiveKeys,
  commitKeys,
  deviceKeys,
  gatewayKeys,
  licenseKeys,
  sessionKeys,
  smartcardKeys,
};
