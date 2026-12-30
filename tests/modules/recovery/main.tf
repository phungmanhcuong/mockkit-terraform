# Application Recovery Controller: switches that move traffic to another region, and checks that it is ready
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

resource "aws_route53recoverycontrolconfig_cluster" "main" {
  name         = var.name
  network_type = var.strict ? "DUALSTACK" : "IPV4"
  tags         = { strict = var.strict }
}

resource "aws_route53recoverycontrolconfig_control_panel" "main" {
  name        = var.strict ? "${var.name}-strict" : var.name
  cluster_arn = aws_route53recoverycontrolconfig_cluster.main.arn
  tags        = { strict = var.strict }
}

resource "aws_route53recoverycontrolconfig_routing_control" "region" {
  for_each          = toset(["east", "west"])
  name              = each.key
  cluster_arn       = aws_route53recoverycontrolconfig_cluster.main.arn
  control_panel_arn = aws_route53recoverycontrolconfig_control_panel.main.arn
}

# without a control panel it is in the default one
resource "aws_route53recoverycontrolconfig_routing_control" "alone" {
  name        = var.strict ? "alone-strict" : "alone"
  cluster_arn = aws_route53recoverycontrolconfig_cluster.main.arn
}

resource "aws_route53recoverycontrolconfig_safety_rule" "one_is_on" {
  name              = var.strict ? "one-is-on-strict" : "one-is-on" # the provider sends a new time only with a new name
  control_panel_arn = aws_route53recoverycontrolconfig_control_panel.main.arn
  wait_period_ms    = var.strict ? 8000 : 5000
  asserted_controls = [for c in aws_route53recoverycontrolconfig_routing_control.region : c.arn]
  tags              = { strict = var.strict }

  rule_config {
    inverted  = false
    threshold = 1
    type      = "ATLEAST"
  }
}

resource "aws_route53recoverycontrolconfig_safety_rule" "switch" {
  name              = "switch"
  control_panel_arn = aws_route53recoverycontrolconfig_control_panel.main.arn
  wait_period_ms    = 5000
  gating_controls   = [aws_route53recoverycontrolconfig_routing_control.region["east"].arn]
  target_controls   = [aws_route53recoverycontrolconfig_routing_control.region["west"].arn]

  rule_config {
    inverted  = false
    threshold = 1
    type      = "ATLEAST"
  }
}

resource "aws_route53_health_check" "east" {
  type                = "RECOVERY_CONTROL"
  routing_control_arn = aws_route53recoverycontrolconfig_routing_control.region["east"].arn
}

# --- is the other region ready? ---

resource "aws_route53recoveryreadiness_cell" "zone" {
  cell_name = "${var.name}-east-1a"
}

resource "aws_route53recoveryreadiness_cell" "region" {
  for_each  = toset(["east", "west"])
  cell_name = "${var.name}-${each.key}"
  cells     = each.key == "east" && var.strict ? [aws_route53recoveryreadiness_cell.zone.arn] : []
  tags      = { strict = var.strict }
}

resource "aws_route53recoveryreadiness_recovery_group" "main" {
  recovery_group_name = var.name
  cells               = [for c in aws_route53recoveryreadiness_cell.region : c.arn]
  tags                = { strict = var.strict }
}

resource "aws_sqs_queue" "orders" {
  name = "${var.name}-orders"
}

resource "aws_route53recoveryreadiness_resource_set" "queues" {
  resource_set_name = "${var.name}-queues"
  resource_set_type = "AWS::SQS::Queue"
  tags              = { strict = var.strict }

  resources {
    resource_arn     = aws_sqs_queue.orders.arn
    readiness_scopes = [aws_route53recoveryreadiness_cell.region["east"].arn]
  }
}

resource "aws_route53_zone" "main" {
  name = "${var.name}.example.com"
}

resource "aws_route53recoveryreadiness_resource_set" "names" {
  resource_set_name = "${var.name}-names"
  resource_set_type = "AWS::Route53RecoveryReadiness::DNSTargetResource"

  resources {
    readiness_scopes = [aws_route53recoveryreadiness_recovery_group.main.arn]
    dns_target_resource {
      domain_name     = "www.${var.name}.example.com"
      hosted_zone_arn = aws_route53_zone.main.arn
      record_type     = "A"
      record_set_id   = "east"
      target_resource {
        r53_resource {
          domain_name   = "east.${var.name}.example.com"
          record_set_id = "east"
        }
      }
    }
  }
}

resource "aws_route53recoveryreadiness_readiness_check" "main" {
  readiness_check_name = var.name
  resource_set_name = (
    var.strict
    ? aws_route53recoveryreadiness_resource_set.names.resource_set_name
    : aws_route53recoveryreadiness_resource_set.queues.resource_set_name
  )
  tags = { strict = var.strict }
}
