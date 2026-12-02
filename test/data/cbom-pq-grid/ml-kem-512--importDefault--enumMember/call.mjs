const ALGS = { kem: 'ml-kem-512' };
import crypto from 'node:crypto';
const kp = crypto.generateKeyPairSync(ALGS.kem);
