import ssl


def modern():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_groups("X25519MLKEM768")
    return ctx

# ssl.PROTOCOL_TLSv1_1 and set_ciphers("RC4-SHA") appear only here.
NOTE = "ctx.set_ciphers(\"RC4-SHA\")"
