const crypto = require('node:crypto');
class Settings { constructor() { this.curve = 'prime256v1'; } }
crypto.generateKeyPairSync('ec', { namedCurve: new Settings().curve });
