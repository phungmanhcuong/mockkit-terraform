# A small module for the tests of the command and the fixture
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "name" { type = string }

variable "buckets" {
  type    = list(string)
  default = ["files", "logs"]
}

resource "aws_iam_role" "app" {
  name = var.name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_ssm_parameter" "role" {
  name  = "/${var.name}/role"
  type  = "String"
  value = aws_iam_role.app.arn
}

resource "aws_s3_bucket" "this" {
  count  = length(var.buckets)
  bucket = "${var.name}-${var.buckets[count.index]}"
  tags   = { app = var.name }
}

output "parameter" { value = aws_ssm_parameter.role.name }
