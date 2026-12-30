# What the recorded module does not have: changes, flow logs, servers as endpoints, custom routing and sharing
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

locals {
  tags = { step = tostring(var.step) }
}

resource "aws_vpc" "main" {
  cidr_block = "10.61.0.0/16"
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_subnet" "main" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.61.1.0/28"
}

data "aws_ami" "linux" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-*-x86_64"]
  }
}

resource "aws_instance" "web" {
  ami           = data.aws_ami.linux.id
  instance_type = "t3.micro"
  subnet_id     = aws_subnet.main.id
}

resource "aws_s3_bucket" "logs" {
  bucket = "${var.name}-accelerator-logs"
}

# --- the normal kind

resource "aws_globalaccelerator_accelerator" "main" {
  name            = "${var.name}-${var.step}"
  ip_address_type = "DUAL_STACK"
  enabled         = true
  tags            = local.tags

  attributes {
    flow_logs_enabled   = true
    flow_logs_s3_bucket = aws_s3_bucket.logs.id
    flow_logs_s3_prefix = "step-${var.step}/"
  }
}

resource "aws_globalaccelerator_listener" "web" {
  accelerator_arn = aws_globalaccelerator_accelerator.main.arn
  client_affinity = var.step == 1 ? "NONE" : "SOURCE_IP"
  protocol        = "TCP"

  port_range {
    from_port = 80
    to_port   = 80
  }

  port_range {
    from_port = 443
    to_port   = 443 + var.step
  }
}

resource "aws_globalaccelerator_endpoint_group" "web" {
  listener_arn                  = aws_globalaccelerator_listener.web.arn
  health_check_protocol         = "HTTP"
  health_check_path             = "/health"
  health_check_port             = 8080
  health_check_interval_seconds = 10
  threshold_count               = 2
  traffic_dial_percentage       = 50 * var.step

  endpoint_configuration {
    endpoint_id = aws_instance.web.id
    weight      = 10 * var.step
  }

  port_override {
    listener_port = 443
    endpoint_port = 8443
  }
}

# --- custom routing

resource "aws_globalaccelerator_custom_routing_accelerator" "games" {
  name    = "${var.name}-games"
  enabled = true
  tags    = local.tags
}

resource "aws_globalaccelerator_custom_routing_listener" "games" {
  accelerator_arn = aws_globalaccelerator_custom_routing_accelerator.games.arn

  port_range {
    from_port = 5000
    to_port   = 6000 + var.step
  }
}

resource "aws_globalaccelerator_custom_routing_endpoint_group" "games" {
  listener_arn = aws_globalaccelerator_custom_routing_listener.games.arn

  destination_configuration {
    from_port = 7000
    to_port   = 7010
    protocols = ["UDP"]
  }

  endpoint_configuration {
    endpoint_id = aws_subnet.main.id
  }
}

# --- another account may use the server

resource "aws_globalaccelerator_cross_account_attachment" "shared" {
  name       = "${var.name}-shared"
  principals = var.step == 1 ? ["444455556666"] : ["444455556666", "777788889999"]
  tags       = local.tags

  resource {
    endpoint_id = aws_instance.web.arn
    region      = "us-east-1"
  }
}

# --- reading

data "aws_globalaccelerator_accelerator" "main" {
  name       = aws_globalaccelerator_accelerator.main.name
  depends_on = [aws_globalaccelerator_accelerator.main]
}

data "aws_globalaccelerator_custom_routing_accelerator" "games" {
  arn = aws_globalaccelerator_custom_routing_accelerator.games.arn
}

output "found" { value = data.aws_globalaccelerator_accelerator.main.dns_name == aws_globalaccelerator_accelerator.main.dns_name }
output "names" { value = [aws_globalaccelerator_accelerator.main.dns_name, aws_globalaccelerator_accelerator.main.dual_stack_dns_name] }
output "families" { value = length(aws_globalaccelerator_accelerator.main.ip_sets) }
