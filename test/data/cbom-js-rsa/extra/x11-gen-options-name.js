const crypto = require('crypto');

// generateKeyPairSync options behind a name.
const RSA_OPTIONS = { modulusLength: 1024, publicExponent: 3 };
function make() {
  return crypto.generateKeyPairSync('rsa', RSA_OPTIONS);
}
module.exports = { make };
