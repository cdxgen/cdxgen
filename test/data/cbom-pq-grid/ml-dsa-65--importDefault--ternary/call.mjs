import crypto from 'node:crypto';
const kp = crypto.generateKeyPairSync(process.env.KEM_ALGORITHM ? process.env.KEM_ALGORITHM : 'ml-dsa-65');
