const { createPrivateKey } = require('node:crypto');
const seed = Buffer.alloc(32, 7);
const key = createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ML-KEM-768' });
console.log(key.asymmetricKeyType);
