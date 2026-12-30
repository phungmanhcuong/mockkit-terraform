# Lines to AWS: single ones and a bundle, the three kinds of interfaces on them, and gateways to the networks
# The one with a transit gateway is in cloud-wan: the AWS provider sleeps for 2 minutes when it deletes that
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

variable "changed" {
  type    = bool
  default = false
}

locals {
  tags = { Changed = tostring(var.changed) }
}

data "aws_dx_locations" "all" {}

data "aws_dx_location" "main" {
  location_code = tolist(data.aws_dx_locations.all.location_codes)[0]
}

# Lines

resource "aws_dx_connection" "main" {
  name            = "${var.name}-main"
  bandwidth       = "10Gbps"
  location        = data.aws_dx_location.main.location_code
  request_macsec  = true
  encryption_mode = var.changed ? "must_encrypt" : "should_encrypt"
  tags            = local.tags
}

resource "aws_dx_macsec_key_association" "main" {
  connection_id = aws_dx_connection.main.id
  ckn           = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  cak           = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
}

resource "aws_dx_connection" "bundled" {
  count     = 2
  name      = "${var.name}-${count.index}"
  bandwidth = "1Gbps"
  location  = data.aws_dx_location.main.location_code
}

resource "aws_dx_lag" "main" {
  name                  = var.changed ? "${var.name}-new" : var.name
  connections_bandwidth = "1Gbps"
  location              = data.aws_dx_location.main.location_code
  tags                  = local.tags
}

resource "aws_dx_connection_association" "main" {
  connection_id = aws_dx_connection.bundled[0].id
  lag_id        = aws_dx_lag.main.id
}

resource "aws_dx_lag" "from_line" {
  name                  = "${var.name}-line"
  connection_id         = aws_dx_connection.bundled[1].id
  connections_bandwidth = "1Gbps"
  location              = data.aws_dx_location.main.location_code
}

# Networks

resource "aws_vpc" "main" {
  cidr_block = "10.44.0.0/16"
}

resource "aws_vpn_gateway" "main" {
  vpc_id          = aws_vpc.main.id
  amazon_side_asn = "64700"
}

# Gateways

resource "aws_dx_gateway" "private" {
  name            = var.changed ? "${var.name}-new" : "${var.name}-private"
  amazon_side_asn = "64512"
  tags            = local.tags
}

resource "aws_dx_gateway" "transit" {
  name            = "${var.name}-transit"
  amazon_side_asn = "64513"
}

resource "aws_dx_gateway_association" "private" {
  dx_gateway_id         = aws_dx_gateway.private.id
  associated_gateway_id = aws_vpn_gateway.main.id
  allowed_prefixes      = var.changed ? ["10.44.0.0/16", "10.45.0.0/16"] : ["10.44.0.0/16"]
}

# Interfaces

resource "aws_dx_private_virtual_interface" "gateway" {
  connection_id                    = aws_dx_connection.main.id
  dx_gateway_id                    = aws_dx_gateway.private.id
  name                             = "${var.name}-private"
  vlan                             = 101
  address_family                   = "ipv4"
  bgp_asn                          = 65010
  mtu                              = var.changed ? 9001 : 1500
  sitelink_enabled                 = var.changed
  rate_limit                       = "2Gbps"
  prefix_pool_allocated_count_ipv4 = var.changed ? 300 : 200
  tags                             = local.tags
}

resource "aws_dx_private_virtual_interface" "network" {
  connection_id    = aws_dx_lag.main.id
  vpn_gateway_id   = aws_vpn_gateway.main.id
  name             = "${var.name}-network"
  vlan             = 102
  address_family   = "ipv4"
  bgp_asn_long     = "4200000001"
  amazon_address   = "192.168.1.1/30"
  customer_address = "192.168.1.2/30"
  bgp_auth_key     = "not-a-secret"
}

resource "aws_dx_transit_virtual_interface" "main" {
  connection_id  = aws_dx_connection.main.id
  dx_gateway_id  = aws_dx_gateway.transit.id
  name           = "${var.name}-transit"
  vlan           = 103
  address_family = "ipv4"
  bgp_asn        = 65010
  mtu            = var.changed ? 8500 : 1500
  tags           = local.tags
}

resource "aws_dx_public_virtual_interface" "main" {
  connection_id         = aws_dx_connection.main.id
  name                  = "${var.name}-public"
  vlan                  = 104
  address_family        = "ipv4"
  bgp_asn               = 65010
  amazon_address        = "203.0.113.1/30"
  customer_address      = "203.0.113.2/30"
  route_filter_prefixes = ["203.0.113.0/30", "203.0.113.4/30"]
  tags                  = local.tags
}

# Reading

data "aws_dx_connection" "main" {
  name       = aws_dx_connection.main.name
  depends_on = [aws_dx_macsec_key_association.main]
}

data "aws_dx_gateway" "private" {
  name = aws_dx_gateway.private.name
}

data "aws_dx_router_configuration" "main" {
  virtual_interface_id   = aws_dx_private_virtual_interface.gateway.id
  router_type_identifier = "CiscoSystemsInc-2900SeriesRouters-IOS124"
}

output "same_line" { value = data.aws_dx_connection.main.id == aws_dx_connection.main.id }
output "same_gateway" { value = data.aws_dx_gateway.private.id == aws_dx_gateway.private.id }
output "router" { value = data.aws_dx_router_configuration.main.router[0].vendor }
output "side" { value = aws_dx_private_virtual_interface.network.amazon_side_asn }
output "prefixes" { value = aws_dx_gateway_association.private.allowed_prefixes }
output "key" { value = aws_dx_macsec_key_association.main.secret_arn }
output "mtu" { value = aws_dx_private_virtual_interface.gateway.mtu }
