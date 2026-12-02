const ALG = 'ml-kem-768';
const crypto = require('node:crypto');
const kp = crypto.generateKeyPairSync(ALG);
