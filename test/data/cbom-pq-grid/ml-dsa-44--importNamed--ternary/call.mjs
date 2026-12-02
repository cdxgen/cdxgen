import { generateKeyPairSync } from 'node:crypto';
const kp = generateKeyPairSync(process.env.KEM_ALGORITHM ? process.env.KEM_ALGORITHM : 'ml-dsa-44');
