const crypto = require('node:crypto');
module.exports = (d) => crypto.createHash('sha256').update(d).digest();
