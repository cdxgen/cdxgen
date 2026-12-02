const ALGS = { kem: 'ml-dsa-65' };
const { createPrivateKey } = require('node:crypto');
const seed = Buffer.alloc(32, 7);
const key = createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: ALGS.kem });
console.log(key.asymmetricKeyType);
