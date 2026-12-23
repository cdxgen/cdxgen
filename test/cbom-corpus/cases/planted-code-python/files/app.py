"""A small service module that wraps a session key, signs a release and seals a record."""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def wrap_session_key(session_key: bytes) -> bytes:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return private_key.public_key().encrypt(session_key, oaep)


def sign_release(manifest: bytes) -> bytes:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    return signing_key.sign(manifest, ec.ECDSA(hashes.SHA256()))


def seal(record: bytes) -> bytes:
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, record, None)


if __name__ == "__main__":
    assert len(wrap_session_key(os.urandom(32))) == 256
    assert sign_release(b"release 1.0")
    assert len(seal(b"record")) == 12 + 6 + 16
    print("ok code-python")
