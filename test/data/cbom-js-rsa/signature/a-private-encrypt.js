const crypto = require('node:crypto');

// The private-key operation of an RSA signature, on a block the caller prepares.
function signBlock(privateKey, block) {
  return crypto.privateEncrypt(privateKey, block);
}

module.exports = { signBlock };
