const crypto = require('node:crypto');
const [name] = ['x25519'];
crypto.generateKeyPairSync(name);
