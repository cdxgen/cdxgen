const { webcrypto: { subtle } } = require('node:crypto');
subtle.generateKey({ name: 'ML-KEM-1024' }, true, ['encapsulateKey', 'decapsulateKey']).then((kp) => console.log(kp.publicKey.algorithm.name));
