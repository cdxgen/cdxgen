import hashlib
import sys


def old_hash(password: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password, salt, 1_300_000)


def new_hash(password: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)


if __name__ == "__main__":
    print(old_hash(sys.argv[1].encode(), sys.argv[2].encode()).hex())
    print(new_hash(sys.argv[1].encode(), sys.argv[2].encode()).hex())
