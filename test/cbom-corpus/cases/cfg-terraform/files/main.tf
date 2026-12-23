resource "tls_private_key" "web" {
  algorithm = "RSA"
  rsa_bits  = 3072
}

resource "tls_private_key" "api" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "aws_kms_key" "release" {
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
}

# resource "aws_kms_key" "old" { customer_master_key_spec = "RSA_2048" }

variable "label" {
  default = "RSA_4096"
}
