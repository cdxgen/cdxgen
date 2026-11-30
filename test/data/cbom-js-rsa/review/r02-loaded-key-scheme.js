const crypto = require('crypto');
const fs = require('fs');

// A key loaded from a file states no type: the digest name keeps its RSA scheme.
const key = crypto.createPrivateKey(fs.readFileSync('/etc/app/key.pem'));
function sign(data) {
  return crypto.sign('RSA-SHA256', data, key);
}
function signChained(data) {
  return crypto.createSign('RSA-SHA384').update(data).sign(key);
}
module.exports = { sign, signChained };
