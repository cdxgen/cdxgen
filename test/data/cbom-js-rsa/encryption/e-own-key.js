const crypto = require('node:crypto');

// A key pair made here, then the public key as the first argument.
function sealForNewKey(secret) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  return { sealed: crypto.publicEncrypt(publicKey, secret), privateKey };
}

module.exports = { sealForNewKey };
