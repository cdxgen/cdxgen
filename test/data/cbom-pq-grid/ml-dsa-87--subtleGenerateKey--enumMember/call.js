const ALGS = { kem: 'ml-dsa-87' };
const { webcrypto: { subtle } } = require('node:crypto');
subtle.generateKey({ name: ALGS.kem }, true, ['sign', 'verify']).then((kp) => console.log(kp.publicKey.algorithm.name));
