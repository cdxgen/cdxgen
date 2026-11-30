const crypto = require('crypto');
const { ENCRYPT_OPTIONS } = require('./x15-shared.js');

// Options imported from another file.
function seal(publicKey, secret) {
  return crypto.publicEncrypt({ ...ENCRYPT_OPTIONS, key: publicKey }, secret);
}
module.exports = { seal };
