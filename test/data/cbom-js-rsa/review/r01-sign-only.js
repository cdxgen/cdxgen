const crypto = require('crypto');

// Signing only: a chained Sign object and one held by a name, each with an
// EC key made here and a digest name that says RSA. Node.js signs with ECDSA.
function chained(data) {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}
function held(data) {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(data);
  return signer.sign({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
}
function oneCall(data) {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return crypto.sign('RSA-SHA256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
}
module.exports = { chained, held, oneCall };
