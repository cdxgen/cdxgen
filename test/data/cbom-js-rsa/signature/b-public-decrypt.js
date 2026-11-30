const crypto = require('node:crypto');

// The other side of a: the block comes back with the public key.
function openBlock(publicKey, signature) {
  return crypto.publicDecrypt(publicKey, signature);
}

module.exports = { openBlock };
