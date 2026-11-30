const { publicEncrypt, privateDecrypt, constants } = require('node:crypto');

// Destructured functions and constants, no padding: OAEP with SHA-1.
function seal(publicKey, secret) {
  return publicEncrypt(publicKey, secret);
}
// Destructured constants: RSA_NO_PADDING.
function raw(publicKey, block) {
  return publicEncrypt({ key: publicKey, padding: constants.RSA_NO_PADDING }, block);
}
function open(privateKey, sealed) {
  return privateDecrypt({ key: privateKey, padding: constants.RSA_PKCS1_PADDING }, sealed);
}
module.exports = { seal, raw, open };
