const crypto = require('node:crypto');

// The source of the same digest call the build output carries, so a tree that
// keeps both counts the call site once.
async function digest(data) {
  return crypto.subtle.digest('SHA-256', data);
}

module.exports = { digest };
