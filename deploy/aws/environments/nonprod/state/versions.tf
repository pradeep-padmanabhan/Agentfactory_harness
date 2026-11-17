terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
  # One-time human bootstrap with LOCAL state, then migrated into the bucket it creates.
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id] # refuse to run against any other account
  default_tags {
    tags = {
      "panasa:environment" = var.environment
      "panasa:managed-by"  = "terraform"
      "panasa:stack"       = "state"
    }
  }
}
