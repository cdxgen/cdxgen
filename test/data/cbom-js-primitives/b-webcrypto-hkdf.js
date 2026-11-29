const crypto = require('node:crypto');

// Control: the same call with a key derivation function.
async function derive(keyMaterial, salt, info) {
  return crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, keyMaterial, 256);
}

module.exports = { derive };
