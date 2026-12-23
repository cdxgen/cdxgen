class rsa:
    """A stand-in that makes no key."""

    @staticmethod
    def generate_private_key(public_exponent, key_size):
        return (public_exponent, key_size)
