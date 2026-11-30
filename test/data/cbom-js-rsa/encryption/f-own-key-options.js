const crypto = require('node:crypto');

// Control for e: the same, with the key inside an options object.
function sealForNewKey(secret) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });
  return { sealed: crypto.publicEncrypt({ key: publicKey }, secret), privateKey };
}

module.exports = { sealForNewKey };
