const crypto = require('crypto');

// Negative: PSS padding constant with an EC key made here. Node signs with ECDSA.
function sign(data) {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
}
// Negative: a method called publicEncrypt on an object that is not node:crypto.
const box = { publicEncrypt: (k, d) => d };
function notCrypto(k, d) {
  return box.publicEncrypt(k, d);
}
module.exports = { sign, notCrypto };
