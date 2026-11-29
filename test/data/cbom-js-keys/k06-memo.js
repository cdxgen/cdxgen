const crypto = require('node:crypto');

// Generated inside a function, kept in a module-level binding: one key for the process.
let cached;
function keyPair() {
  if (!cached) {
    cached = crypto.generateKeyPairSync('x25519');
  }
  return cached;
}

function agree(peerPublicKey) {
  return crypto.diffieHellman({ privateKey: keyPair().privateKey, publicKey: peerPublicKey });
}

module.exports = { agree };
