terraform {
  required_providers {
    c = {
      source  = "cdxcanary/infra"
      version = "1.0.0"
    }
    aws = {
      source  = "hashicorp/aws"
      version = "5.0.0"
    }
  }
}

module "m" {
  source  = "cdxcanary/net/aws"
  version = "1.0.0"
}
