const crypto = require('node:crypto');
module.exports = () => crypto.generateKeyPairSync('x25519');
