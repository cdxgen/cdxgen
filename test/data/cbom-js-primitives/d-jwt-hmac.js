const jwt = require('jsonwebtoken');

// Tokens authenticated with a shared secret: HS256 by default, HS384 by name.
function byDefault(payload, secret) {
  return jwt.sign(payload, secret);
}

function byName(payload, secret) {
  return jwt.sign(payload, secret, { algorithm: 'HS384' });
}

module.exports = { byDefault, byName };
