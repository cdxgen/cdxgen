const { generateKeyPairSync } = require('node:crypto');
const kp = generateKeyPairSync(process.env.KEM_ALGORITHM ? process.env.KEM_ALGORITHM : 'ml-kem-1024');
