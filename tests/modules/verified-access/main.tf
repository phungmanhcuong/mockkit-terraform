# Verified Access: programs of the company without a VPN
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }
}

variable "name" { type = string }

data "aws_availability_zones" "all" {
  state = "available"
}

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
}

resource "aws_subnet" "this" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(aws_vpc.main.cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.all.names[count.index]
}

variable "note" {
  type    = string
  default = "one"
}

resource "tls_private_key" "web" {
  algorithm = "RSA"
}

resource "tls_self_signed_cert" "web" {
  private_key_pem       = tls_private_key.web.private_key_pem
  validity_period_hours = 24
  allowed_uses          = ["server_auth"]

  subject {
    common_name = "app.example.com"
  }
}

resource "aws_acm_certificate" "web" {
  private_key      = tls_private_key.web.private_key_pem
  certificate_body = tls_self_signed_cert.web.cert_pem
}

resource "aws_verifiedaccess_instance" "main" {
  description = var.note
}

resource "aws_verifiedaccess_trust_provider" "users" {
  policy_reference_name    = "users"
  trust_provider_type      = "user"
  user_trust_provider_type = "oidc"

  oidc_options {
    authorization_endpoint = "https://id.example.com/authorize"
    client_id              = "app"
    client_secret          = "not-a-secret"
    issuer                 = "https://id.example.com"
    scope                  = "openid"
    token_endpoint         = "https://id.example.com/token"
    user_info_endpoint     = "https://id.example.com/user"
  }
}

resource "aws_verifiedaccess_instance_trust_provider_attachment" "users" {
  verifiedaccess_instance_id       = aws_verifiedaccess_instance.main.id
  verifiedaccess_trust_provider_id = aws_verifiedaccess_trust_provider.users.id
}

resource "aws_verifiedaccess_group" "staff" {
  verifiedaccess_instance_id = aws_verifiedaccess_instance_trust_provider_attachment.users.verifiedaccess_instance_id
  policy_document            = "permit(principal, action, resource);"
}

resource "aws_security_group" "app" {
  name   = var.name
  vpc_id = aws_vpc.main.id
}

resource "aws_network_interface" "app" {
  subnet_id = aws_subnet.this[0].id
}

resource "aws_verifiedaccess_endpoint" "app" {
  application_domain       = "app.example.com"
  attachment_type          = "vpc"
  domain_certificate_arn   = aws_acm_certificate.web.arn
  endpoint_domain_prefix   = "app"
  endpoint_type            = "network-interface"
  security_group_ids       = [aws_security_group.app.id]
  verified_access_group_id = aws_verifiedaccess_group.staff.id

  network_interface_options {
    network_interface_id = aws_network_interface.app.id
    port                 = 443
    protocol             = "https"
  }
}

resource "aws_cloudwatch_log_group" "access" {
  name = "/access/${var.name}"
}

resource "aws_verifiedaccess_instance_logging_configuration" "main" {
  verifiedaccess_instance_id = aws_verifiedaccess_instance.main.id

  access_logs {
    cloudwatch_logs {
      enabled   = true
      log_group = aws_cloudwatch_log_group.access.id
    }
  }
}
