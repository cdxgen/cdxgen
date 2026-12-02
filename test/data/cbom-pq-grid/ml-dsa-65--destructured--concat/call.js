const { generateKeyPairSync } = require('node:crypto');
const kp = generateKeyPairSync('ml-dsa-' + '65');
