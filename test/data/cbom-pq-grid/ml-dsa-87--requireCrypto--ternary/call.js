const { generateKeyPairSync } = require('crypto');
const kp = generateKeyPairSync(process.env.KEM_ALGORITHM ? process.env.KEM_ALGORITHM : 'ml-dsa-87');
