const crypto = require('node:crypto');

// A MAC through node:crypto.
function tag(key, data) {
  return crypto.createHmac('sha3-256', key).update(data).digest();
}

module.exports = { tag };
