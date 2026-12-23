// A checksum of our own, which happens to share method names with node:crypto.
exports.createHash = (_name) => ({ update: (data) => data.length });
