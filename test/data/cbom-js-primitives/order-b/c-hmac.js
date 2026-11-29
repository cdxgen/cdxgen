const crypto = require('node:crypto');
module.exports = (k, d) => crypto.createHmac('sha256', k).update(d).digest();
