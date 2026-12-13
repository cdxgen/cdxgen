const crypto = require('node:crypto');

// Only the specs use this digest, so the component it produces is test scope.
// The file keeps a helper name, because the source analysis skips files that
// carry the test and spec suffixes.
async function digestForSpec(data) {
  return crypto.subtle.digest('SHA-512', data);
}

module.exports = { digestForSpec };
