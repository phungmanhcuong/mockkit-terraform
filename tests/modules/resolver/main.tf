# Questions about names inside a network: the way to our own name servers and back, a DNS firewall, and all settings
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

variable "strict" {
  type    = bool
  default = false
}

resource "aws_vpc" "main" {
  cidr_block           = "10.70.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
}

resource "aws_subnet" "this" {
  count             = 3
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.70.${count.index}.0/24"
  availability_zone = "us-east-1${["a", "b", "c"][count.index]}"
}

resource "aws_security_group" "dns" {
  name   = var.name
  vpc_id = aws_vpc.main.id
}

# --- endpoints and rules

resource "aws_route53_resolver_endpoint" "in" {
  name               = "${var.name}-in"
  direction          = "INBOUND"
  protocols          = ["Do53", "DoH"]
  security_group_ids = [aws_security_group.dns.id]

  dynamic "ip_address" {
    for_each = slice(aws_subnet.this[*].id, 0, var.strict ? 3 : 2)
    content { subnet_id = ip_address.value }
  }

  tags = { Name = var.name, strict = var.strict }
}

resource "aws_route53_resolver_endpoint" "out" {
  name               = "${var.name}-out${var.strict ? "-strict" : ""}"
  direction          = "OUTBOUND"
  security_group_ids = [aws_security_group.dns.id]

  ip_address {
    subnet_id = aws_subnet.this[0].id
    ip        = "10.70.0.10"
  }
  ip_address {
    subnet_id = aws_subnet.this[1].id
    ip        = "10.70.1.10"
  }
}

resource "aws_route53_resolver_rule" "office" {
  name                 = "${var.name}-office"
  domain_name          = "office.example.com"
  rule_type            = "FORWARD"
  resolver_endpoint_id = aws_route53_resolver_endpoint.out.id
  tags                 = { strict = var.strict }

  target_ip { ip = "192.0.2.53" }
  target_ip {
    ip   = var.strict ? "192.0.2.55" : "192.0.2.54"
    port = 5353
  }
}

resource "aws_route53_resolver_rule" "own" {
  domain_name = "own.office.example.com"
  rule_type   = "SYSTEM"
}

resource "aws_route53_resolver_rule_association" "this" {
  for_each         = { office = aws_route53_resolver_rule.office.id, own = aws_route53_resolver_rule.own.id }
  name             = each.key
  resolver_rule_id = each.value
  vpc_id           = aws_vpc.main.id
}

# --- the firewall

resource "aws_route53_resolver_firewall_domain_list" "this" {
  for_each = {
    bad  = var.strict ? ["bad.example.com.", "worse.example.com."] : ["bad.example.com."]
    good = ["good.example.com."]
    odd  = ["odd.example.com."]
  }
  name    = "${var.name}-${each.key}"
  domains = each.value
}

resource "aws_route53_resolver_firewall_rule_group" "main" {
  name = var.name
  tags = { strict = var.strict }
}

resource "aws_route53_resolver_firewall_rule" "good" {
  name                               = "good"
  action                             = "ALLOW"
  priority                           = 10
  firewall_domain_list_id            = aws_route53_resolver_firewall_domain_list.this["good"].id
  firewall_domain_redirection_action = "TRUST_REDIRECTION_DOMAIN"
  firewall_rule_group_id             = aws_route53_resolver_firewall_rule_group.main.id
}

resource "aws_route53_resolver_firewall_rule" "bad" {
  name                    = "bad"
  action                  = "BLOCK"
  block_response          = "OVERRIDE"
  block_override_dns_type = "CNAME"
  block_override_domain   = "stop.example.com"
  block_override_ttl      = 1
  priority                = var.strict ? 25 : 20
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.this["bad"].id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.main.id
}

resource "aws_route53_resolver_firewall_rule" "odd" {
  name                    = "odd"
  action                  = var.strict ? "BLOCK" : "ALERT"
  block_response          = var.strict ? "NODATA" : null
  priority                = 30
  q_type                  = "TXT"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.this["odd"].id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.main.id
}

resource "aws_route53_resolver_firewall_rule" "tunnel" {
  name                   = "tunnel"
  action                 = "ALERT"
  priority               = 40
  dns_threat_protection  = "DNS_TUNNELING"
  confidence_threshold   = var.strict ? "LOW" : "HIGH"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.main.id
}

resource "aws_route53_resolver_firewall_rule_group_association" "main" {
  name                   = var.name
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.main.id
  mutation_protection    = "DISABLED"
  priority               = var.strict ? 102 : 101
  vpc_id                 = aws_vpc.main.id
}

# --- settings of the network, and the log

resource "aws_route53_resolver_firewall_config" "main" {
  resource_id        = aws_vpc.main.id
  firewall_fail_open = var.strict ? "DISABLED" : "ENABLED"
}

resource "aws_route53_resolver_config" "main" {
  resource_id              = aws_vpc.main.id
  autodefined_reverse_flag = var.strict ? "DISABLE" : "ENABLE"
}

resource "aws_route53_resolver_dnssec_config" "main" {
  resource_id = aws_vpc.main.id
}

resource "aws_s3_bucket" "log" {
  bucket = "${var.name}-questions"
}

resource "aws_route53_resolver_query_log_config" "main" {
  name            = var.name
  destination_arn = aws_s3_bucket.log.arn
  tags            = { strict = var.strict }
}

resource "aws_route53_resolver_query_log_config_association" "main" {
  resolver_query_log_config_id = aws_route53_resolver_query_log_config.main.id
  resource_id                  = aws_vpc.main.id
}

# --- looking for them

data "aws_route53_resolver_endpoint" "in" {
  resolver_endpoint_id = aws_route53_resolver_endpoint.in.id
}

data "aws_route53_resolver_rule" "office" {
  resolver_rule_id = aws_route53_resolver_rule.office.id
}

data "aws_route53_resolver_rules" "own" {
  rule_type  = "SYSTEM"
  depends_on = [aws_route53_resolver_rule.own]
}

data "aws_route53_resolver_firewall_config" "main" {
  resource_id = aws_route53_resolver_firewall_config.main.resource_id
}

data "aws_route53_resolver_firewall_domain_list" "bad" {
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.this["bad"].id
}

data "aws_route53_resolver_firewall_rule_group" "main" {
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.main.id
}

data "aws_route53_resolver_firewall_rule_group_association" "main" {
  firewall_rule_group_association_id = aws_route53_resolver_firewall_rule_group_association.main.id
}

data "aws_route53_resolver_firewall_rules" "main" {
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.main.id
  action                 = "ALLOW"
  depends_on             = [aws_route53_resolver_firewall_rule.bad, aws_route53_resolver_firewall_rule.good]
}

data "aws_route53_resolver_query_log_config" "main" {
  resolver_query_log_config_id = aws_route53_resolver_query_log_config.main.id
}

output "own_rules" { value = length(data.aws_route53_resolver_rules.own.resolver_rule_ids) }
output "addresses" { value = length(data.aws_route53_resolver_endpoint.in.ip_addresses) }
output "open" { value = data.aws_route53_resolver_firewall_config.main.firewall_fail_open }
