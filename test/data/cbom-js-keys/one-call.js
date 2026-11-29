const crypto = require('node:crypto');

// The one-call key agreement, with a key pair made when the module loads
const local = crypto.generateKeyPairSync('x25519');

function agree(peerPublicKey) {
  return crypto.diffieHellman({ privateKey: local.privateKey, publicKey: peerPublicKey });
}

module.exports = { agree };
