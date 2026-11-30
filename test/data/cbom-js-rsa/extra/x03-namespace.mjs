import * as nc from 'crypto';

// Namespace import; numeric padding values.
export const noPad = (k, b) => nc.publicEncrypt({ key: k, padding: 3 }, b);
export const oaep = (k, b) => nc.publicEncrypt({ key: k, padding: 4, oaepHash: 'sha512' }, b);
export const pkcs1 = (k, b) => nc.publicEncrypt({ key: k, padding: 1 }, b);
