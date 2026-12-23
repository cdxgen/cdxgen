const crypto = require('node:crypto');
function make(fallback) {
  return crypto.generateKeyPairSync(fallback ? 'x25519' : 'ed448');
}
module.exports = make;
make(true);
make(false);
