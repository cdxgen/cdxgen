require "openssl"

def legacy
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.min_version = OpenSSL::SSL::TLS1_VERSION
  ctx.ciphers = "DES-CBC3-SHA"
  ctx.ecdh_curves = "X25519MLKEM768:X25519"
  ctx
end
