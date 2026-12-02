const { createPrivateKey } = require('node:crypto');
const seed = Buffer.alloc(32, 7);
const key = createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: `ml-dsa-87` });
console.log(key.asymmetricKeyType);
