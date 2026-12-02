const { webcrypto: { subtle } } = require('node:crypto');
subtle.generateKey({ name: 'ml-dsa-44' }, true, ['sign', 'verify']).then((kp) => console.log(kp.publicKey.algorithm.name));
