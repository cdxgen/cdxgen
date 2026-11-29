const crypto = require('node:crypto');

// A P-256 key is not a weak key: its size must not be compared with RSA's 2048.
const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

function sign(data) {
  return crypto.sign('sha256', data, pair.privateKey);
}

module.exports = { sign };
