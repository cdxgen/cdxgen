const crypto = require('node:crypto');

// Control: a key that comes from outside the file and nothing else. Only the key says RSA.
function sign(privateKey, data) {
  return crypto.sign('sha256', data, privateKey);
}

module.exports = { sign };
