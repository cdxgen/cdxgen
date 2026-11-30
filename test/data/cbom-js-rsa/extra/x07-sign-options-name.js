const crypto = require('crypto');

// The sign options behind a name, with an rsa key made here.
function sign(data) {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const options = { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING };
  return crypto.sign('sha512', data, options);
}
module.exports = { sign };
