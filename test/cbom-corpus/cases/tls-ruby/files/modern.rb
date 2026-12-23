require "openssl"

def modern
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.min_version = OpenSSL::SSL::TLS1_3_VERSION
  ctx.ecdh_curves = "X25519MLKEM768"
  ctx
end
