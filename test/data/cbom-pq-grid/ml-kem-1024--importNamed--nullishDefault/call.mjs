import { generateKeyPairSync } from 'node:crypto';
const kp = generateKeyPairSync(process.env.KEM_ALGORITHM ?? 'ml-kem-1024');
