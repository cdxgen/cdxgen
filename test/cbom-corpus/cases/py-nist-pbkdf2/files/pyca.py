import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def old_key(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=20, salt=salt, iterations=1_300_000)
    return kdf.derive(password)


def new_key(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    return kdf.derive(password)


if __name__ == "__main__":
    print(old_key(sys.argv[1].encode(), sys.argv[2].encode()).hex())
    print(new_key(sys.argv[1].encode(), sys.argv[2].encode()).hex())
