import { generateKeyPairSync } from 'node:crypto';
const kp = generateKeyPairSync('ml-dsa-65');
function make(algorithm = 'ml-dsa-65') {

  return generateKeyPairSync(algorithm);
}
make();
