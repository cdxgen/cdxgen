const crypto = require('node:crypto');

// The other side of f.
function verify(publicKey, data, signature) {
  return crypto.verify('sha256', data, { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }, signature);
}

module.exports = { verify };
