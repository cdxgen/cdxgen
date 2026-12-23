const crypto = require('node:crypto');
function pick(i) { return ['x25519', 'ed448'][i]; }
crypto.generateKeyPairSync(pick(0));
