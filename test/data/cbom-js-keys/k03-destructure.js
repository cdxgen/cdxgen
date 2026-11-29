const crypto = require('node:crypto');

// Destructured key pair; the one-call sign takes its scheme from the key.
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');

function sign(data) {
  return crypto.sign(null, data, privateKey);
}

function verify(data, signature) {
  return crypto.verify(null, data, publicKey, signature);
}

module.exports = { sign, verify };
