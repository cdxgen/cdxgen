const ALGS = { kem: 'ml-kem-768' };
const { generateKeyPairSync } = require('crypto');
const kp = generateKeyPairSync(ALGS.kem);
