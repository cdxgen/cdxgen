const crypto = require('crypto');

// The callback form of crypto.sign, and generateKeyPair's callback halves.
function signLater(data, done) {
  crypto.generateKeyPair('rsa', { modulusLength: 2048 }, (err, publicKey, privateKey) => {
    if (err) return done(err);
    crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }, done);
    crypto.publicEncrypt(publicKey, data);
  });
}
module.exports = { signLater };
