const crypto = require('node:crypto');

// Six key pairs. For four of them the name says what the key is for.
const pairs = {
  x25519: () => crypto.generateKeyPairSync('x25519'),
  ed25519: () => crypto.generateKeyPairSync('ed25519'),
  mlKem: () => crypto.generateKeyPairSync('ml-kem-768'),
  mlDsa: () => crypto.generateKeyPairSync('ml-dsa-65'),
  rsa: () => crypto.generateKeyPairSync('rsa', { modulusLength: 3072 }),
  ec: () => crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }),
};

module.exports = { pairs };
