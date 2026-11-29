const crypto = require('node:crypto');

async function kem() {
  const keys = await crypto.subtle.generateKey({ name: 'ML-KEM-768' }, false, ['encapsulateBits', 'decapsulateBits']);
  const { ciphertext } = await crypto.subtle.encapsulateBits({ name: 'ML-KEM-768' }, keys.publicKey);
  return crypto.subtle.decapsulateBits({ name: 'ML-KEM-768' }, keys.privateKey, ciphertext);
}

async function dsa(data) {
  const keys = await crypto.subtle.generateKey({ name: 'ML-DSA-65' }, false, ['sign', 'verify']);
  return crypto.subtle.sign({ name: 'ML-DSA-65' }, keys.privateKey, data);
}

async function mac(data) {
  const key = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-384' }, false, ['sign']);
  return crypto.subtle.sign({ name: 'HMAC' }, key, data);
}

async function seal(data) {
  const keys = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    false,
    ['encrypt', 'decrypt'],
  );
  return crypto.subtle.encrypt({ name: 'RSA-OAEP' }, keys.publicKey, data);
}

async function wrap(key) {
  const kek = await crypto.subtle.generateKey({ name: 'AES-KW', length: 256 }, false, ['wrapKey']);
  return crypto.subtle.wrapKey('raw', key, kek, { name: 'AES-KW' });
}

module.exports = { kem, dsa, mac, seal, wrap };
