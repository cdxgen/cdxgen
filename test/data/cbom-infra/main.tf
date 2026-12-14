resource "tls_private_key" "rsa" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_private_key" "ec" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "aws_kms_key" "signing" {
  key_spec = "ECC_NIST_P384"
}

resource "aws_lb_listener" "legacy" {
  port     = 443
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}

resource "aws_lb_listener" "pq" {
  port     = 8443
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
}
