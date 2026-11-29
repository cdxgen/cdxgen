const crypto = require('node:crypto');
const fs = require('node:fs');

// A key defined in one module and used in another.
const issuerKey = crypto.createPrivateKey(fs.readFileSync('/etc/app/issuer.pem'));

module.exports = { issuerKey };
