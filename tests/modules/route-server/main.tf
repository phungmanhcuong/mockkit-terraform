# A route server: routers in the network tell it their routes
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

variable "minutes" {
  type    = number
  default = 2
}

resource "aws_vpc_route_server" "main" {
  amazon_side_asn           = 65000
  persist_routes            = "enable"
  persist_routes_duration   = var.minutes
  sns_notifications_enabled = false
}

resource "aws_vpc_route_server_vpc_association" "main" {
  route_server_id = aws_vpc_route_server.main.route_server_id
  vpc_id          = aws_vpc.main.id
}

resource "aws_route_table" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_vpc_route_server_propagation" "main" {
  route_server_id = aws_vpc_route_server_vpc_association.main.route_server_id
  route_table_id  = aws_route_table.main.id
}

resource "aws_vpc_route_server_endpoint" "main" {
  route_server_id = aws_vpc_route_server_vpc_association.main.route_server_id
  subnet_id       = aws_subnet.this[0].id
}

resource "aws_vpc_route_server_peer" "router" {
  route_server_endpoint_id = aws_vpc_route_server_endpoint.main.route_server_endpoint_id
  peer_address             = "10.0.0.77"

  bgp_options {
    peer_asn                = 65001
    peer_liveness_detection = "bgp-keepalive"
  }
}
