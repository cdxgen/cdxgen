const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

// A signing key pair made when the module loads, and the token it signs
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function token(user) {
  return jwt.sign({ sub: user.id }, signing.privateKey, { algorithm: 'RS256' });
}

module.exports = { token };
