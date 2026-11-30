const crypto = require('node:crypto');

// A key that comes from outside the file, and PKCS #1 v1.5 padding in the call.
function sign(privateKey, data) {
  return crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING });
}

module.exports = { sign };
