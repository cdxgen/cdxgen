const ALGS = { kem: 'ml-dsa-44' };
const { generateKeyPairSync } = require('node:crypto');
const pair = generateKeyPairSync(ALGS.kem);
const pem = pair.publicKey.export({ type: 'spki', format: 'pem' });
const { createPublicKey } = require('node:crypto');
const key = createPublicKey(pem);
console.log(key.asymmetricKeyType);
