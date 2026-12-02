const { generateKeyPairSync: makeKeyPair } = require('node:crypto');
const kp = makeKeyPair('ml-kem-1024');
function make(algorithm = 'ml-kem-1024') {
  const { generateKeyPairSync } = require('node:crypto');
  return generateKeyPairSync(algorithm);
}
make();
