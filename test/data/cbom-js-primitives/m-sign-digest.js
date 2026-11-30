const crypto = require('node:crypto');

// The digest names only the hash; the key decides the signature scheme.
function byDigest(privateKey, data) {
  return crypto.createSign('sha256').update(data).sign(privateKey);
}

// An RSA- prefixed name gives the RSA scheme while the key is not tracked.
function byScheme(privateKey, data) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

function oneCall(privateKey, data) {
  return crypto.sign('sha384', data, privateKey);
}

module.exports = { byDigest, byScheme, oneCall };
