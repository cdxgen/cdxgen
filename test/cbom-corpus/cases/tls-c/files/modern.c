#include <openssl/ssl.h>

void modern(SSL_CTX *ctx) {
  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384");
  SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
}

// SSL_CTX_set_cipher_list(ctx, "RC4-SHA") appears only here.
static const char *kNote = "SSL_CTX_set_cipher_list(ctx, \"RC4-SHA\")";
