const crypto = require('node:crypto');
async function run(_input, curve = 'P-256') {
  return crypto.webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify']);
}
run('x');
