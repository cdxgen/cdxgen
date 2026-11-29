const crypto = require('node:crypto');

// Node's KDFs name their digest as an argument; the digest is a hash, the KDF is the algorithm.
function expand(ikm, salt, info) {
  return crypto.hkdfSync('sha384', ikm, salt, info, 48);
}

function stretch(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 600000, 32, 'sha256');
}

function memoryHard(password, salt) {
  return crypto.scryptSync(password, salt, 32);
}

module.exports = { expand, stretch, memoryHard };
