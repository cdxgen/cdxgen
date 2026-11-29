const jwt = require('jsonwebtoken');
const { issuerKey } = require('./lib/keys');

function token(payload) {
  return jwt.sign(payload, issuerKey, { algorithm: 'ES256' });
}

module.exports = { token };
