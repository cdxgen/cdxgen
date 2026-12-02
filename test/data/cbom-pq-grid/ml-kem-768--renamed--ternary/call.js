const { generateKeyPairSync: makeKeyPair } = require('node:crypto');
const kp = makeKeyPair(process.env.KEM_ALGORITHM ? process.env.KEM_ALGORITHM : 'ml-kem-768');
