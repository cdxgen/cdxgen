const crypto = require('node:crypto');

// The options object of a, under a name.
function seal(publicKey, secret) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return crypto.publicEncrypt(options, secret);
}

module.exports = { seal };
