const jwt = require('jsonwebtoken');
// Options behind a name that set no algorithm: HS256 by default.
const OPTIONS = { expiresIn: '1h' };
function issue(payload, secret) { return jwt.sign(payload, secret, OPTIONS); }
module.exports = { issue };
