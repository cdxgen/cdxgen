const crypto = require('crypto');
const fs = require('fs');

// A key loaded from a file, then used positionally. The call alone says RSA.
const publicKey = crypto.createPublicKey(fs.readFileSync('/etc/app/pub.pem'));
const privateKey = crypto.createPrivateKey(fs.readFileSync('/etc/app/key.pem'));
function roundTrip(secret) {
  const sealed = crypto.publicEncrypt(publicKey, secret);
  return crypto.privateDecrypt(privateKey, sealed);
}
module.exports = { roundTrip };
