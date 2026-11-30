const crypto = require('node:crypto');

// Control: the key inside an options object written in the call.
function seal(publicKey, secret) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { seal };
