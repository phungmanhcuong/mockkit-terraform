# DNS beyond records: private zones with several networks, a signed zone, the log of all questions, traffic policies
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "name" { type = string }

variable "ttl" {
  type    = number
  default = 60
}

data "aws_caller_identity" "me" {}

resource "aws_route53_zone" "main" {
  name = "${var.name}.example.net"
}

resource "aws_vpc" "this" {
  count      = 3
  cidr_block = "10.${60 + count.index}.0.0/16"
}

resource "aws_route53_zone" "inside" {
  name    = "shop.internal"
  comment = "Private names, ${var.ttl} seconds"

  dynamic "vpc" {
    for_each = slice(aws_vpc.this[*].id, 0, 2)
    content { vpc_id = vpc.value }
  }

  lifecycle { ignore_changes = [vpc] }
}

resource "aws_route53_vpc_association_authorization" "third" {
  zone_id = aws_route53_zone.inside.id
  vpc_id  = aws_vpc.this[2].id
}

resource "aws_route53_zone_association" "third" {
  zone_id = aws_route53_vpc_association_authorization.third.zone_id
  vpc_id  = aws_route53_vpc_association_authorization.third.vpc_id
}

resource "aws_route53_zone" "exclusive" {
  name          = "exclusive.example.net"
  force_destroy = true # the list of records does not delete them
}

resource "aws_route53_records_exclusive" "all" {
  zone_id = aws_route53_zone.exclusive.zone_id

  resource_record_set {
    name = "www.exclusive.example.net"
    type = "A"
    ttl  = var.ttl
    resource_records { value = "192.0.2.70" }
  }
}

# --- the log of all questions

resource "aws_cloudwatch_log_group" "questions" {
  name = "/aws/route53/${var.name}"
}

resource "aws_cloudwatch_log_resource_policy" "route53" {
  policy_name = var.name
  policy_document = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "route53.amazonaws.com" }
      Action    = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource  = "arn:aws:logs:*:*:log-group:/aws/route53/*"
    }]
  })
}

resource "aws_route53_query_log" "main" {
  depends_on               = [aws_cloudwatch_log_resource_policy.route53]
  zone_id                  = aws_route53_zone.main.zone_id
  cloudwatch_log_group_arn = aws_cloudwatch_log_group.questions.arn
}

# --- a signed zone

resource "aws_kms_key" "signing" {
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "dnssec-route53.amazonaws.com" }
        Action    = ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign", "kms:CreateGrant"]
        Resource  = "*"
      },
      {
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
    ]
  })
}

resource "aws_route53_key_signing_key" "main" {
  name                       = "main_key"
  hosted_zone_id             = aws_route53_zone.main.id
  key_management_service_arn = aws_kms_key.signing.arn
}

resource "aws_route53_hosted_zone_dnssec" "main" {
  hosted_zone_id = aws_route53_key_signing_key.main.hosted_zone_id
}

# --- traffic policies

data "aws_route53_traffic_policy_document" "main" {
  record_type    = "A"
  start_endpoint = "web"

  endpoint {
    id    = "web"
    type  = "value"
    value = "192.0.2.80"
  }
}

resource "aws_route53_traffic_policy" "main" {
  name     = var.name
  comment  = "The way to the shop, ${var.ttl} seconds"
  document = data.aws_route53_traffic_policy_document.main.json
}

resource "aws_route53_traffic_policy_instance" "main" {
  name                   = "policy.${aws_route53_zone.main.name}"
  traffic_policy_id      = aws_route53_traffic_policy.main.id
  traffic_policy_version = aws_route53_traffic_policy.main.version
  hosted_zone_id         = aws_route53_zone.main.zone_id
  ttl                    = var.ttl
}

# --- looking for them

data "aws_route53_zone" "by_name" {
  name         = "${aws_route53_zone.inside.name}."
  private_zone = true
}

data "aws_route53_zones" "all" {
  depends_on = [aws_route53_zone.main, aws_route53_zone.exclusive, aws_route53_zone.inside]
}

output "zones" { value = length(data.aws_route53_zones.all.ids) }
output "found" { value = data.aws_route53_zone.by_name.zone_id == aws_route53_zone.inside.zone_id }
output "signed" { value = aws_route53_key_signing_key.main.ds_record }
