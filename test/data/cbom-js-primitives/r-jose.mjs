import * as jose from 'jose';

// JWS with a shared secret is a MAC.
export async function mac(secret) {
  return new jose.SignJWT({ sub: '1' }).setProtectedHeader({ alg: 'HS512' }).sign(secret);
}

// JWE: the key management algorithm and the content encryption algorithm.
export async function seal(publicKey) {
  return new jose.CompactEncrypt(new TextEncoder().encode('x'))
    .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })
    .encrypt(publicKey);
}

export async function sealEcdh(publicKey) {
  return new jose.CompactEncrypt(new TextEncoder().encode('x'))
    .setProtectedHeader({ alg: 'ECDH-ES+A256KW', enc: 'A128CBC-HS256' })
    .encrypt(publicKey);
}

export async function check(token, key) {
  return jose.jwtVerify(token, key, { algorithms: ['HS256', 'ES384'] });
}
