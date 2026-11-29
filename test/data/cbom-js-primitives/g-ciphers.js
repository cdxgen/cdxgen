const crypto = require('node:crypto');

// Three ciphers: two that authenticate the data and one that does not.
function gcm(key, iv) {
  return crypto.createCipheriv('aes-256-gcm', key, iv);
}

function chacha(key, iv) {
  return crypto.createCipheriv('chacha20-poly1305', key, iv);
}

function cbc(key, iv) {
  return crypto.createCipheriv('aes-256-cbc', key, iv);
}

module.exports = { gcm, chacha, cbc };
