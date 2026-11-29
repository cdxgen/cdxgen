const crypto = require('node:crypto');

// Callback form; a 1024-bit RSA key is below the minimum strength.
function make(done) {
  crypto.generateKeyPair('rsa', { modulusLength: 1024 }, (err, publicKey, privateKey) => {
    if (err) return done(err);
    return done(null, crypto.sign('sha256', Buffer.from('x'), privateKey));
  });
}

module.exports = { make };
