import { generateKeyPairSync } from 'node:crypto';
const kp = generateKeyPairSync(`ml-kem-512`);
