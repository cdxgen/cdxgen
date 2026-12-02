const { webcrypto: { subtle } } = require('node:crypto');
subtle.generateKey({ name: 'ml-kem-512' }, true, ['encapsulateKey', 'decapsulateKey']).then((kp) => console.log(kp.publicKey.algorithm.name));
function make(algorithm = 'ml-kem-512') {
  const { generateKeyPairSync } = require('node:crypto');
  return generateKeyPairSync(algorithm);
}
make();
