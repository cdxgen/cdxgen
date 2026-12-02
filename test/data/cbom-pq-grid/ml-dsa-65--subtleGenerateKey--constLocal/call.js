const ALG = 'ml-dsa-65';
const { webcrypto: { subtle } } = require('node:crypto');
subtle.generateKey({ name: ALG }, true, ['sign', 'verify']).then((kp) => console.log(kp.publicKey.algorithm.name));
