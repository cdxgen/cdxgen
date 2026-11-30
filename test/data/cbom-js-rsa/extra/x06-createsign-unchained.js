const crypto = require('crypto');

// The createSign object under a name: update and sign on separate lines.
function signWithNewKey(data) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const signer = crypto.createSign('SHA256');
  signer.update(data);
  signer.end();
  const signature = signer.sign(privateKey);
  const verifier = crypto.createVerify('SHA256');
  verifier.update(data);
  return verifier.verify(publicKey, signature);
}
// The same with PSS padding given to the unchained sign.
function signPss(data) {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const signer = crypto.createSign('RSA-SHA384');
  signer.update(data);
  return signer.sign({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
}
module.exports = { signWithNewKey, signPss };
