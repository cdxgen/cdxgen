const crypto = require('node:crypto');
const fs = require('node:fs');

// The key reaches the crypto call through a parameter; the caller in this file loads it.
function signWith(key, data) {
  return crypto.sign('sha256', data, key);
}

function signRelease(data) {
  return signWith(crypto.createPrivateKey(fs.readFileSync('/etc/release/signing.pem')), data);
}

module.exports = { signRelease };
