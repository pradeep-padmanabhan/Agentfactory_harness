terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
  # Partial configuration: `terraform init -backend-config=backend.hcl` (see backend.hcl.example).
  # State is per stack and per account; S3 native locking (use_lockfile), no DynamoDB table.
  backend "s3" {}
}

# D16F F7.1 (F71-D5): IAM and Organizations CloudTrail events are delivered in us-east-1 only;
# the deployment guard's IAM detective rule lives there.
provider "aws" {
  alias               = "us_east_1"
  region              = "us-east-1"
  allowed_account_ids = [var.account_id]
  default_tags {
    tags = {
      "panasa:environment" = var.environment
      "panasa:managed-by"  = "terraform"
      "panasa:stack"       = "platform"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id] # refuse to run against any other account
  default_tags {
    tags = {
      "panasa:environment" = var.environment
      "panasa:managed-by"  = "terraform"
      "panasa:stack"       = "platform"
    }
  }
}
