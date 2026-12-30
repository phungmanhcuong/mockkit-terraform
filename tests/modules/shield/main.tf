# Shield Advanced: the subscription, protected things, groups of them, and the response team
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

# AWS keeps a subscription for a year. Without skip_destroy, terraform destroy ends with an error, here as on AWS
resource "aws_shield_subscription" "main" {
  skip_destroy = true
}

data "aws_caller_identity" "me" {}

data "aws_region" "here" {}

resource "aws_eip" "main" {
  domain = "vpc"
}

locals { # Shield has a name of its own for an address. It refuses aws_eip.main.arn
  account = data.aws_caller_identity.me.account_id
  address = "arn:aws:ec2:${data.aws_region.here.region}:${local.account}:eip-allocation/${aws_eip.main.id}"
}

resource "aws_shield_protection" "address" {
  name         = "${var.name}-address"
  resource_arn = local.address
  tags         = { strict = var.strict }

  depends_on = [aws_shield_subscription.main]
}

resource "aws_route53_health_check" "main" {
  ip_address       = aws_eip.main.public_ip
  port             = 443
  type             = "TCP"
  request_interval = 30
}

resource "aws_shield_protection_health_check_association" "main" {
  health_check_arn     = aws_route53_health_check.main.arn
  shield_protection_id = aws_shield_protection.address.id
}

data "aws_shield_protection" "address" {
  resource_arn = aws_shield_protection.address.resource_arn
}

# --- a load balancer with a web ACL: Shield can block an attack by itself ---

resource "aws_vpc" "main" {
  cidr_block = "10.70.0.0/16"
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

data "aws_availability_zones" "all" {
  state = "available"
}

resource "aws_subnet" "main" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.70.${count.index}.0/24"
  availability_zone = data.aws_availability_zones.all.names[count.index]
}

resource "aws_lb" "main" {
  name    = var.name
  subnets = aws_subnet.main[*].id

  depends_on = [aws_internet_gateway.main]
}

resource "aws_wafv2_web_acl" "main" {
  name  = var.name
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  visibility_config {
    cloudwatch_metrics_enabled = false
    metric_name                = var.name
    sampled_requests_enabled   = false
  }
}

resource "aws_wafv2_web_acl_association" "main" {
  resource_arn = aws_lb.main.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}

resource "aws_shield_protection" "balancer" {
  name         = "${var.name}-balancer"
  resource_arn = aws_lb.main.arn

  depends_on = [aws_shield_subscription.main]
}

resource "aws_shield_application_layer_automatic_response" "main" {
  resource_arn = aws_shield_protection.balancer.resource_arn
  action       = var.strict ? "BLOCK" : "COUNT"

  depends_on = [aws_wafv2_web_acl_association.main]
}

# --- groups ---

resource "aws_shield_protection_group" "all" {
  protection_group_id = "${var.name}-all"
  aggregation         = var.strict ? "SUM" : "MAX"
  pattern             = "ALL"
  tags                = { strict = var.strict }

  depends_on = [aws_shield_subscription.main]
}

resource "aws_shield_protection_group" "some" {
  protection_group_id = "${var.name}-some"
  aggregation         = "MEAN"
  pattern             = "ARBITRARY"
  members             = [aws_shield_protection.address.resource_arn]
}

resource "aws_shield_protection_group" "balancers" {
  protection_group_id = "${var.name}-balancers"
  aggregation         = "MEAN"
  pattern             = "BY_RESOURCE_TYPE"
  resource_type       = "APPLICATION_LOAD_BALANCER"

  depends_on = [aws_shield_subscription.main]
}

# --- the response team ---

resource "aws_iam_role" "team" {
  name = "${var.name}-response-team"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "drt.shield.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "team" {
  role       = aws_iam_role.team.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSShieldDRTAccessPolicy"
}

resource "aws_shield_drt_access_role_arn_association" "main" {
  role_arn = aws_iam_role.team.arn

  depends_on = [aws_iam_role_policy_attachment.team, aws_shield_subscription.main]
}

resource "aws_s3_bucket" "logs" {
  bucket = "${var.name}-logs"
}

resource "aws_shield_drt_access_log_bucket_association" "main" {
  log_bucket              = aws_s3_bucket.logs.id
  role_arn_association_id = aws_shield_drt_access_role_arn_association.main.id
}

resource "aws_shield_proactive_engagement" "main" {
  enabled = !var.strict

  emergency_contact {
    contact_notes = "at night"
    email_address = "night@example.com"
    phone_number  = "+12358132134"
  }

  dynamic "emergency_contact" {
    for_each = var.strict ? ["day@example.com"] : []
    content {
      email_address = emergency_contact.value
    }
  }

  depends_on = [aws_shield_drt_access_role_arn_association.main]
}
