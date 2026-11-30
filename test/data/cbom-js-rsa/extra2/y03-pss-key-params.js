const crypto = require('crypto');
// rsa-pss key parameters state the digest; createPublicKey with an RSA-only encoding.
function sign(d) {
  const { privateKey } = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha384', mgf1HashAlgorithm: 'sha384', saltLength: 48 });
  return crypto.sign(null, d, privateKey);
}
function load(der, secret) {
  const key = crypto.createPublicKey({ key: der, format: 'der', type: 'pkcs1' });
  return crypto.publicEncrypt(key, secret);
}
module.exports = { sign, load };
