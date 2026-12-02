const { generateKeyPairSync } = require('crypto');
const kp = generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-dsa-44');
