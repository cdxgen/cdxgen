const crypto = require('node:crypto');
const crc = require('./crc');

// MD5 as a cache key protects nothing, and it is still a use of MD5.
function cacheKey(url) {
  return crypto.createHash('md5').update(url).digest('hex');
}

// Names in strings and comments, such as RSA-2048 or createHash('sha1'), are
// not uses of anything.
const SUPPORTED = ['RSA-2048', 'AES-256-CBC', 'ECDSA'];
const banner = 'createHash("sha1") is not allowed';

// The same method name on an unrelated object.
function tally(data) {
  return crc.createHash('sha1').update(data);
}

module.exports = { cacheKey, SUPPORTED, banner, tally };
