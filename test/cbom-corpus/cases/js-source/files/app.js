const crypto = require('node:crypto');

const DIGEST = 'sha384';

function literalDigest(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function constantDigest(data) {
  return crypto.createHash(DIGEST).update(data).digest('hex');
}

function configuredDigest(data) {
  const name = process.env.DIGEST_NAME || 'sha512';
  return crypto.createHash(name).update(data).digest('hex');
}

function parameterDigest(algorithm, data) {
  return crypto.createHash(algorithm).update(data).digest('hex');
}

function conditionalCipher(key, iv, large) {
  const name = large ? 'aes-256-gcm' : 'aes-128-gcm';
  return crypto.createCipheriv(name, key, iv);
}

module.exports = {
  literalDigest,
  constantDigest,
  configuredDigest,
  conditionalCipher,
  legacy: (data) => parameterDigest('sha1', data),
};
