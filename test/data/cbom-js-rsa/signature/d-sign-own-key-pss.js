const crypto = require('node:crypto');

// The same as c, with PSS padding in the call.
function signWithNewKey(data) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const signature = crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
  return { signature, publicKey };
}

module.exports = { signWithNewKey };
