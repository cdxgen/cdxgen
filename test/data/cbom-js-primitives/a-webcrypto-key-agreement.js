const crypto = require('node:crypto');

// WebCrypto key agreement. deriveBits and deriveKey are the calls that agree on the key.
async function ecdhBits(privateKey, publicKey) {
  return crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
}

async function ecdhKey(privateKey, publicKey) {
  return crypto.subtle.deriveKey({ name: 'ECDH', public: publicKey }, privateKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
}

async function x25519Bits(privateKey, publicKey) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: publicKey }, privateKey, 256);
}

module.exports = { ecdhBits, ecdhKey, x25519Bits };
