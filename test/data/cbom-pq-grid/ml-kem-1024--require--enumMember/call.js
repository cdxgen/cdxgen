const ALGS = { kem: 'ml-kem-1024' };
const crypto = require('node:crypto');
const kp = crypto.generateKeyPairSync(ALGS.kem);
