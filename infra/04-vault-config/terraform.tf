terraform {
  required_version = ">= 1.11"

  backend "s3" {}

  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "~> 5.0"
    }
  }
}
