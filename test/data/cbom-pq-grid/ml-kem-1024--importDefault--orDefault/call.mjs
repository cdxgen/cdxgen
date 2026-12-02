import crypto from 'node:crypto';
const kp = crypto.generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
