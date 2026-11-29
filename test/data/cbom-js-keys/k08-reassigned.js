const crypto = require('node:crypto');

// Two possible origins for one binding.
let key = crypto.generateKeyPairSync('ed25519').privateKey;
if (process.env.RELEASE_KEY) {
  key = crypto.createPrivateKey(process.env.RELEASE_KEY);
}

function sign(data) {
  return crypto.sign(null, data, key);
}

module.exports = { sign };
