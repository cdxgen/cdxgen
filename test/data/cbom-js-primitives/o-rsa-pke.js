const crypto = require('node:crypto');

// publicEncrypt pads with OAEP by default, so this is RSAES-OAEP encryption.
function seal(publicKey, data) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, data);
}

function open(privateKey, data) {
  return crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha256' }, data);
}

module.exports = { seal, open };
