const crypto = require('crypto');

function rsaNull(d) { const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); return crypto.sign(null, d, privateKey); }
function rsaSha3(d) { const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); return crypto.sign('sha3-512', d, privateKey); }
function rsaMd5(d) { const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); return crypto.sign('md5', d, privateKey); }
function rsaS512t(d) { const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); return crypto.sign('sha512-256', d, privateKey); }
function ecNull(d) { const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); return crypto.sign(null, d, privateKey); }
function ecSha3(d) { const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); return crypto.sign('sha3-256', d, privateKey); }
function ecSha1(d) { const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); return crypto.sign('sha1', d, privateKey); }
function dsaSha1(d) { const { privateKey } = crypto.generateKeyPairSync('dsa', { modulusLength: 2048 }); return crypto.sign('sha1', d, privateKey); }
function ecRsaName(d) { const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); return crypto.sign('RSA-SHA256', d, privateKey); }
function ecCreateSignRsaName(d) { const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); return crypto.createSign('RSA-SHA256').update(d).sign(privateKey); }
function pssKeySha3(d) { const { privateKey } = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048 }); return crypto.sign('sha3-256', d, privateKey); }
function pssKeyNull(d) { const { privateKey } = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha384' }); return crypto.sign(null, d, privateKey); }
module.exports = { rsaNull, rsaSha3, rsaMd5, rsaS512t, ecNull, ecSha3, ecSha1, dsaSha1, ecRsaName, ecCreateSignRsaName, pssKeySha3, pssKeyNull };
