const crypto = require('node:crypto');
crypto.generateKeyPairSync('x25519');
crypto.generateKeyPairSync('ed25519');
crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
