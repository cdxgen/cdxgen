const crypto = require('node:crypto');

// createSign with an RSA name, and PSS padding where the key is given.
function sign(privateKey, data) {
  return crypto
    .createSign('RSA-SHA256')
    .update(data)
    .sign({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
}

module.exports = { sign };
