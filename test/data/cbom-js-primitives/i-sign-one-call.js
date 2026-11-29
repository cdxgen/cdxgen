const crypto = require('node:crypto');

// Node's one-call signature: the first argument is the digest, the key decides the rest.
function sign(data, privateKey) {
  return crypto.sign('sha512', data, privateKey);
}

module.exports = { sign };
