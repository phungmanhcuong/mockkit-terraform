# A Route 53 Profile: the same names, rules and DNS firewall in many networks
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

variable "step" {
  type    = number
  default = 1
}

resource "aws_vpc" "main" {
  count      = 2
  cidr_block = "10.7${count.index + 2}.0.0/16"
}

resource "aws_route53profiles_profile" "main" {
  name = var.name
  tags = { step = tostring(var.step) }
}

resource "aws_route53profiles_association" "main" {
  count       = 2
  name        = "${var.name}-${count.index}"
  profile_id  = aws_route53profiles_profile.main.id
  resource_id = aws_vpc.main[count.index].id
  tags        = { step = tostring(var.step) }
}

resource "aws_route53_zone" "inside" {
  name = "${var.name}.internal"
  vpc {
    vpc_id = aws_vpc.main[0].id
  }
}

resource "aws_route53profiles_resource_association" "zone" {
  name         = "zone"
  profile_id   = aws_route53profiles_profile.main.id
  resource_arn = aws_route53_zone.inside.arn
}

resource "aws_route53_resolver_firewall_rule_group" "main" {
  name = var.name
}

resource "aws_route53profiles_resource_association" "firewall" {
  name                = "firewall-${var.step}" # the provider can only change it together with its name
  profile_id          = aws_route53profiles_profile.main.id
  resource_arn        = aws_route53_resolver_firewall_rule_group.main.arn
  resource_properties = jsonencode({ priority = 100 + var.step })
}

resource "aws_route53_resolver_rule" "main" {
  name        = var.name
  domain_name = "office.example.com"
  rule_type   = "SYSTEM"
}

resource "aws_route53profiles_resource_association" "rule" {
  name         = "rule"
  profile_id   = aws_route53profiles_profile.main.id
  resource_arn = aws_route53_resolver_rule.main.arn
}

data "aws_route53profiles_profile" "main" {
  id = aws_route53profiles_profile.main.id
}

data "aws_route53profiles_profiles" "all" {
  depends_on = [aws_route53profiles_profile.main]
}
