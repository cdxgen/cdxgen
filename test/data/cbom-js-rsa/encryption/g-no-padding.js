const crypto = require('node:crypto');

// RSA with no padding: the call says so.
function raw(publicKey, block) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_NO_PADDING }, block);
}

module.exports = { raw };
