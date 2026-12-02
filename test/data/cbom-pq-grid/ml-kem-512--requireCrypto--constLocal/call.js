const ALG = 'ml-kem-512';
const { generateKeyPairSync } = require('crypto');
const kp = generateKeyPairSync(ALG);
