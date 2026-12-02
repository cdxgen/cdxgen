const { generateKeyPairSync } = require('node:crypto');
const pair = generateKeyPairSync('ml-kem-768');
const pem = pair.publicKey.export({ type: 'spki', format: 'pem' });
const { createPublicKey } = require('node:crypto');
const key = createPublicKey(pem);
console.log(key.asymmetricKeyType);
