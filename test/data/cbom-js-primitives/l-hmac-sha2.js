const crypto = require('node:crypto');

// createHmac('sha256') is HMAC-SHA-256 (1.2.840.113549.2.9), not SHA-256.
function tag(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

module.exports = { tag };
