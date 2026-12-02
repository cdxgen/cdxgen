const { promisify } = require('node:util');
const generateKeyPair = promisify(require('node:crypto').generateKeyPair);
generateKeyPair('ml-kem-768').then((kp) => console.log(kp.publicKey.asymmetricKeyType));
function make(algorithm = 'ml-kem-768') {
  const { generateKeyPairSync } = require('node:crypto');
  return generateKeyPairSync(algorithm);
}
make();
