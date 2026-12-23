const crypto = require('node:crypto');

// The size is not known here, so none may be stated.
function keys(bits) {
  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });
}

module.exports = keys;
