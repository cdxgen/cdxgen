import ssl


def legacy():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("DES-CBC3-SHA:AES128-SHA:!aNULL")
    ctx.set_ecdh_curve("prime256v1")
    return ctx


def mixed():
    ctx = ssl.create_default_context()
    ctx.set_groups("X25519MLKEM768:x25519")
    return ctx
