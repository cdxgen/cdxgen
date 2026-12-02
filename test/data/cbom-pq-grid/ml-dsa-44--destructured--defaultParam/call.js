const { generateKeyPairSync } = require('node:crypto');
const kp = generateKeyPairSync('ml-dsa-44');
function make(algorithm = 'ml-dsa-44') {
  const { generateKeyPairSync } = require('node:crypto');
  return generateKeyPairSync(algorithm);
}
make();
