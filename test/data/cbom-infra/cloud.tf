resource "aws_cloudfront_distribution" "site" {
  enabled = true
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:000000000000:certificate/example"
    minimum_protocol_version = "TLSv1_2016" # legacy clients
  }
}

resource "google_kms_crypto_key" "signer" {
  name    = "signer"
  purpose = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "EC_SIGN_P384_SHA384"
  }
}

resource "google_kms_crypto_key" "pss" {
  name = "pss"
  version_template {
    algorithm = "RSA_SIGN_PSS_3072_SHA256"
  }
}

resource "google_compute_ssl_policy" "custom" {
  name            = "custom"
  profile         = "CUSTOM"
  min_tls_version = "TLS_1_0"
  custom_features = [
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
  ]
}

resource "aws_acm_certificate" "ec" {
  domain_name   = "example.com"
  key_algorithm = "EC_prime256v1"
}

resource "aws_acm_certificate" "secp384" {
  domain_name   = "example.org"
  key_algorithm = "EC_secp384r1"
}

resource "azurerm_key_vault_key" "k1" {
  name     = "k1"
  key_type = "EC"
  curve    = "P-256K"
}

resource "aws_kms_key" "k1" {
  customer_master_key_spec = "ECC_SECG_P256K1"
}

resource "aws_lb_listener" "from_var" {
  ssl_policy = var.ssl_policy
}

resource "aws_lb_listener" "from_local" {
  ssl_policy = local.policy # ELBSecurityPolicy-2016-08
}

resource "aws_lb_listener" "strict" {
  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"
}

resource "tls_private_key" "commented" {
  /*
  algorithm = "RSA"
  */
  algorithm = var.algorithm
}
