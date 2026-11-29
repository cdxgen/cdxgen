const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

// Hard-coded secrets. The BOM must say "literal" and must never contain the value.
const SECRET = 'do-not-ship-this-secret-4918';

function token(payload) {
  return jwt.sign(payload, SECRET);
}

function mac(data) {
  const key = crypto.createSecretKey(Buffer.from('another-inline-secret-4918'));
  return crypto.createHmac('sha256', key).update(data).digest();
}

module.exports = { token, mac };
