const crypto = require('node:crypto');

function digest(data) {
  return crypto.createHash('sha256').update(data).digest();
}

// SHAKE is an extendable-output function, not a fixed-length hash.
function xof(data) {
  return crypto.createHash('shake256', { outputLength: 64 }).update(data).digest();
}

module.exports = { digest, xof };
