const crypto = require('crypto');

// Options objects written after their declaration: the padding is unknown.
function memberWrite(publicKey, secret, legacy) {
  const options = { key: publicKey };
  if (legacy) options.padding = crypto.constants.RSA_PKCS1_PADDING;
  return crypto.publicEncrypt(options, secret);
}
function assigned(publicKey, secret) {
  const options = { key: publicKey };
  Object.assign(options, { padding: crypto.constants.RSA_NO_PADDING });
  return crypto.publicEncrypt(options, secret);
}
function reassigned(publicKey, secret) {
  let options = { key: publicKey };
  options = { key: publicKey, padding: 3 };
  return crypto.publicEncrypt(options, secret);
}
module.exports = { memberWrite, assigned, reassigned };
