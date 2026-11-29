const crypto = require('node:crypto');

const ecb = (key) => crypto.createCipheriv('aes-128-ecb', key, null);
const ccm = (key, iv) => crypto.createCipheriv('aes-256-ccm', key, iv, { authTagLength: 16 });
const tdes = (key, iv) => crypto.createCipheriv('des-ede3-cbc', key, iv);
const wrap = (key, iv) => crypto.createCipheriv('id-aes256-wrap', key, iv);
const decrypt = (key, iv) => crypto.createDecipheriv('aes-256-gcm', key, iv);

module.exports = { ecb, ccm, tdes, wrap, decrypt };
