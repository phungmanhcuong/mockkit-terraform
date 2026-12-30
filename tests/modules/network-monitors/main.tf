# Three monitors of CloudWatch: probes between networks, the way from the world, and what flows inside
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

data "aws_caller_identity" "me" {}

data "aws_region" "here" {}

resource "aws_vpc" "main" {
  count      = 2
  cidr_block = "10.7${count.index + 4}.0.0/16"
}

resource "aws_subnet" "main" {
  vpc_id     = aws_vpc.main[0].id
  cidr_block = "10.74.1.0/24"
}

# --- Network Synthetic Monitor ---

resource "aws_networkmonitor_monitor" "main" {
  monitor_name       = var.name
  aggregation_period = var.step == 1 ? 30 : 60
  tags               = { step = tostring(var.step) }
}

resource "aws_networkmonitor_probe" "web" {
  monitor_name     = aws_networkmonitor_monitor.main.monitor_name
  source_arn       = aws_subnet.main.arn
  destination      = "192.168.10.${var.step}"
  destination_port = 443
  protocol         = "TCP"
  packet_size      = 200
  tags             = { step = tostring(var.step) }
}

resource "aws_networkmonitor_probe" "ping" {
  monitor_name = aws_networkmonitor_monitor.main.monitor_name
  source_arn   = aws_subnet.main.arn
  destination  = "2001:db8::10"
  protocol     = "ICMP"
}

# --- Internet Monitor ---

resource "aws_s3_bucket" "measured" {
  bucket = "${var.name}-measured"
}

resource "aws_internetmonitor_monitor" "main" {
  monitor_name                  = var.name
  resources                     = var.step == 1 ? [aws_vpc.main[0].arn] : aws_vpc.main[*].arn
  traffic_percentage_to_monitor = 50 * var.step
  max_city_networks_to_monitor  = 100
  tags                          = { step = tostring(var.step) }

  health_events_config {
    availability_score_threshold = 90 + var.step
    performance_score_threshold  = 95
  }

  internet_measurements_log_delivery {
    s3_config {
      bucket_name         = aws_s3_bucket.measured.id
      bucket_prefix       = "internet"
      log_delivery_status = "ENABLED"
    }
  }
}

resource "aws_internetmonitor_monitor" "resting" {
  monitor_name                  = "${var.name}-resting"
  status                        = "INACTIVE"
  traffic_percentage_to_monitor = 1
}

# --- Network Flow Monitor ---

resource "aws_networkflowmonitor_scope" "main" {
  dynamic "target" {
    for_each = var.step == 1 ? [data.aws_region.here.region] : [data.aws_region.here.region, "us-west-2"]
    content {
      region = target.value
      target_identifier {
        target_type = "ACCOUNT"
        target_id {
          account_id = data.aws_caller_identity.me.account_id
        }
      }
    }
  }
  tags = { step = tostring(var.step) }
}

resource "aws_networkflowmonitor_monitor" "main" {
  monitor_name = var.name
  scope_arn    = aws_networkflowmonitor_scope.main.scope_arn
  tags         = { step = tostring(var.step) }

  local_resource {
    type       = "AWS::EC2::VPC"
    identifier = aws_vpc.main[0].arn
  }

  dynamic "remote_resource" {
    for_each = var.step == 1 ? [] : [aws_vpc.main[1].arn]
    content {
      type       = "AWS::EC2::VPC"
      identifier = remote_resource.value
    }
  }
}
