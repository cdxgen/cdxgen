"use strict";

const { constants, publicEncrypt } = require("node:crypto");

function wrapForOldPeer(publicKey, sessionKey) {
  return publicEncrypt(
    { key: publicKey, padding: constants.RSA_PKCS1_PADDING },
    sessionKey,
  );
}

function wrap(publicKey, sessionKey) {
  return publicEncrypt(
    {
      key: publicKey,
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    sessionKey,
  );
}

module.exports = { wrap, wrapForOldPeer };
