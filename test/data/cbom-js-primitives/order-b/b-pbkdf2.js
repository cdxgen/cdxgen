const crypto = require('node:crypto');
module.exports = (p, s) => crypto.pbkdf2Sync(p, s, 600000, 32, 'sha256');
