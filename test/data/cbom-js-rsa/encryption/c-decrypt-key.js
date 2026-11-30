const crypto = require('node:crypto');

// The other side of b: the key as the first argument of privateDecrypt.
function open(privateKey, sealed) {
  return crypto.privateDecrypt(privateKey, sealed);
}

module.exports = { open };
