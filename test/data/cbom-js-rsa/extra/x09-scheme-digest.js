const crypto = require('crypto');

// A digest name that states the scheme, given to the one-call form.
function sign(privateKey, data) {
  return crypto.sign('RSA-SHA256', data, privateKey);
}
// createSign names that state the scheme.
function legacy(privateKey, data) {
  return crypto.createSign('RSA-SHA1').update(data).sign(privateKey);
}
function md5(privateKey, data) {
  return crypto.createSign('RSA-MD5').update(data).sign(privateKey);
}
module.exports = { sign, legacy, md5 };
