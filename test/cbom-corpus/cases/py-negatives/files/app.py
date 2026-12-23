import hashlib

from local_keys import rsa


def cache_key(url: str) -> str:
    # MD5 as a cache key is still a use of MD5.
    return hashlib.md5(url.encode()).hexdigest()


def stretch(password: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha512", password, salt, 600_000)


# "sha1" in a list of names is not a use of it.
ALGORITHMS = ["sha1", "RSA-1024"]


def make_local_key():
    # A function of the same name in a module of this project.
    return rsa.generate_private_key(public_exponent=3, key_size=1024)
