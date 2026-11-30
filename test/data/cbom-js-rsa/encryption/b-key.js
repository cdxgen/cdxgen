const crypto = require('node:crypto');

// The key as the first argument. Node.js then uses OAEP with SHA-1.
function seal(publicKey, secret) {
  return crypto.publicEncrypt(publicKey, secret);
}

module.exports = { seal };
