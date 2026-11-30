const crypto = require('crypto');

// Verifying only, with a Verify object held by a name.
function check(data, signature) {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const verifier = crypto.createVerify('SHA512');
  verifier.update(data);
  return verifier.verify(publicKey, signature);
}
module.exports = { check };
