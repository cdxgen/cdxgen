const crypto = require('crypto');
// Padding from a parameter: the call says RSA, the scheme is unknown.
function seal(publicKey, secret, padding) {
  return crypto.publicEncrypt({ key: publicKey, padding }, secret);
}
function sign(data, padding) {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return crypto.sign('sha256', data, { key: privateKey, padding });
}
module.exports = { seal, sign };
