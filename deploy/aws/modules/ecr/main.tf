# Image repositories (D16E W8). Immutable tags, scan on push, customer-managed encryption.
# One repository per IMAGE (runtime, control plane, Decision Authority, scanner), never per
# agent: every agent runs the same pinned runtime image (one modular runtime image, CLAUDE.md).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "environment" {
  type = string
}

variable "repositories" {
  type    = list(string)
  default = ["agent-runtime", "factory-control-plane", "decision-authority", "clamav-scanner", "clamav-signature-mirror"]
}

variable "kms_key_arn" {
  type = string
}

variable "keep_images" {
  type    = number
  default = 20
}

variable "tags" {
  type    = map(string)
  default = {}
}

resource "aws_ecr_repository" "this" {
  for_each             = toset(var.repositories)
  name                 = "panasa/${var.environment}/${each.value}"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = var.kms_key_arn
  }
  tags = var.tags
}

resource "aws_ecr_lifecycle_policy" "this" {
  for_each   = aws_ecr_repository.this
  repository = each.value.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the most recent images (deployed digests are kept by count)"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = var.keep_images }
      action       = { type = "expire" }
    }]
  })
}

output "repository_arns" {
  value = { for k, r in aws_ecr_repository.this : k => r.arn }
}

output "repository_urls" {
  value = { for k, r in aws_ecr_repository.this : k => r.repository_url }
}
