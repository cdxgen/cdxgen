const { generateKeyPairSync: makeKeyPair } = require('node:crypto');
const kp = makeKeyPair('ml-dsa-' + '44');
