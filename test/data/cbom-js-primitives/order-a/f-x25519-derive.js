const crypto = require('node:crypto');
module.exports = (a, b) => crypto.subtle.deriveBits({ name: 'X25519', public: b }, a, 256);
