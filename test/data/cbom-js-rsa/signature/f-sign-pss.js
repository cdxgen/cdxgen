const crypto = require('node:crypto');

// A key that comes from outside the file, and PSS padding in the call.
function sign(privateKey, data) {
  return crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
}

module.exports = { sign };
