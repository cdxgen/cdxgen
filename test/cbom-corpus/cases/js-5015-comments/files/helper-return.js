const crypto = require('node:crypto');
function nameOf(n = 'x25519') { return n; }
crypto.generateKeyPairSync(nameOf());
crypto.generateKeyPairSync(nameOf('ed448'));
