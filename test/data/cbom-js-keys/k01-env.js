const crypto = require('node:crypto');

// A private key whose PEM comes from the environment.
const signingKey = crypto.createPrivateKey(process.env.SIGNING_KEY_PEM);

function sign(data) {
  return crypto.sign(null, data, signingKey);
}

module.exports = { sign };
