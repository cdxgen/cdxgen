const { webcrypto: { subtle } } = require('node:crypto');
subtle.generateKey({ name: 'ml-kem-' + '768' }, true, ['encapsulateKey', 'decapsulateKey']).then((kp) => console.log(kp.publicKey.algorithm.name));
