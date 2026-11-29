const jwt = require('jsonwebtoken');

// Literal JWS names in a variable, and an allow-list on verify.
const ALG = 'HS256';
function issue(payload, secret) {
  return jwt.sign(payload, secret, { algorithm: ALG });
}
function check(token, key) {
  return jwt.verify(token, key, { algorithms: ['HS256', 'RS256', 'PS384'] });
}

module.exports = { issue, check };
