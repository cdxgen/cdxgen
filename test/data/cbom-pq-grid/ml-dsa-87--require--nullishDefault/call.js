const crypto = require('node:crypto');
const kp = crypto.generateKeyPairSync(process.env.KEM_ALGORITHM ?? 'ml-dsa-87');
