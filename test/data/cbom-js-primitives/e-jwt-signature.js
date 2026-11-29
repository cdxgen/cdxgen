const jwt = require('jsonwebtoken');

// Control: a token signed with a private key.
function token(payload, privateKey) {
  return jwt.sign(payload, privateKey, { algorithm: 'ES256' });
}

module.exports = { token };
