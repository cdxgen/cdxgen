const ALG = 'ml-dsa-44';
const { createPrivateKey } = require('node:crypto');
const seed = Buffer.alloc(32, 7);
const key = createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: ALG });
console.log(key.asymmetricKeyType);
