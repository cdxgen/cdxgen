const crypto = require('node:crypto');

// Control: a key pair made here, then a one-call signature. PKCS #1 v1.5 by default.
function signWithNewKey(data) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { signature: crypto.sign('sha256', data, privateKey), publicKey };
}

module.exports = { signWithNewKey };
