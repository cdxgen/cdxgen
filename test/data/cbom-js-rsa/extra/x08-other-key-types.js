const crypto = require('crypto');

// Key types other than RSA, made here, then signed with a digest.
function ec(data) {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
  return crypto.sign('sha384', data, privateKey);
}
function dsa(data) {
  const { privateKey } = crypto.generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 256 });
  return crypto.sign('sha256', data, privateKey);
}
function ed(data) {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  return crypto.sign(null, data, privateKey);
}
function rsaSha1(data) {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  return crypto.sign('sha1', data, privateKey);
}
function rsaSha3(data) {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return crypto.sign('sha3-256', data, privateKey);
}
function ecUnchained(data) {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const s = crypto.createSign('sha256');
  s.update(data);
  return s.sign(privateKey);
}
module.exports = { ec, dsa, ed, rsaSha1, rsaSha3, ecUnchained };
