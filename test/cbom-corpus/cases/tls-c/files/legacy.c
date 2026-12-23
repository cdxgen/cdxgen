#include <openssl/ssl.h>

void legacy(SSL_CTX *ctx) {
  SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
  SSL_CTX_set_cipher_list(ctx, "DES-CBC3-SHA");
  SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256");
}
