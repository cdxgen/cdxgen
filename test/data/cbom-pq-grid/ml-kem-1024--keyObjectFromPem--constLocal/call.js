const ALG = 'ml-kem-1024';
const { generateKeyPairSync } = require('node:crypto');
const pair = generateKeyPairSync(ALG);
const pem = pair.publicKey.export({ type: 'spki', format: 'pem' });
const { createPublicKey } = require('node:crypto');
const key = createPublicKey(pem);
console.log(key.asymmetricKeyType);
