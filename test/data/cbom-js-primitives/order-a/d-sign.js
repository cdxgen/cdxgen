const crypto = require('node:crypto');
module.exports = (k, d) => crypto.sign('sha256', d, k);
