const crypto = require('node:crypto');

// Key encapsulation, with a key pair made when the module loads
const local = crypto.generateKeyPairSync('ml-kem-768');

function send() {
  return crypto.encapsulate(local.publicKey);
}

function receive(ciphertext) {
  return crypto.decapsulate(local.privateKey, ciphertext);
}

module.exports = { send, receive };
