const crypto = require('crypto');

// OAEP with SHA-1 written out; and OAEP padding constant with no oaepHash.
function a(publicKey, secret) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' }, secret);
}
function b(publicKey, secret) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, secret);
}
module.exports = { a, b };
