const crypto = require('node:crypto');

// Control: the key type says PSS.
function signWithNewKey(data) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 4096 });
  return { signature: crypto.sign('sha256', data, privateKey), publicKey };
}

module.exports = { signWithNewKey };
