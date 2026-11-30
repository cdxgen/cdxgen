const jwt = require('jsonwebtoken');

// jsonwebtoken options behind a name.
const SIGN_OPTIONS = { algorithm: 'RS256', expiresIn: '1h' };
const VERIFY_OPTIONS = { algorithms: ['RS256', 'PS256'] };
function issue(payload, privateKey) {
  return jwt.sign(payload, privateKey, SIGN_OPTIONS);
}
function check(token, publicKey) {
  return jwt.verify(token, publicKey, VERIFY_OPTIONS);
}
// No algorithm at all: jsonwebtoken defaults to HS256.
function plain(payload, secret) {
  return jwt.sign(payload, secret);
}
module.exports = { issue, check, plain };
