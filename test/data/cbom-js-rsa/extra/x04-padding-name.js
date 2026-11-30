const crypto = require('crypto');

// The padding behind a name with one assignment.
const PADDING = crypto.constants.RSA_NO_PADDING;
function raw(publicKey, block) {
  return crypto.publicEncrypt({ key: publicKey, padding: PADDING }, block);
}
// The whole options object built from a shared base by spread.
const BASE = { padding: crypto.constants.RSA_PKCS1_PADDING };
function legacy(publicKey, secret) {
  return crypto.publicEncrypt({ ...BASE, key: publicKey }, secret);
}
module.exports = { raw, legacy };
