# Lines and interfaces that one company makes for another one, and gateways that somebody has to accept
# The mock has one account. So the owner has another number here, and the same account accepts everything.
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

variable "other_account" {
  type    = string
  default = "444455556666"
}

locals {
  tags = { Changed = tostring(var.changed) }
}

data "aws_caller_identity" "me" {}

resource "aws_dx_connection" "main" {
  name      = var.name
  bandwidth = "10Gbps"
  location  = "EqDC2"
}

# A part of a line

resource "aws_dx_hosted_connection" "main" {
  connection_id    = aws_dx_connection.main.id
  name             = "${var.name}-part"
  bandwidth        = "500Mbps"
  owner_account_id = var.other_account
  vlan             = 300
}

resource "aws_dx_connection_confirmation" "main" {
  connection_id = aws_dx_hosted_connection.main.id
}

# Interfaces

resource "aws_vpc" "main" {
  cidr_block = "10.45.0.0/16"
}

resource "aws_vpn_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_dx_gateway" "transit" {
  name            = "${var.name}-transit"
  amazon_side_asn = "64513"
}

resource "aws_dx_hosted_private_virtual_interface" "main" {
  connection_id    = aws_dx_connection.main.id
  owner_account_id = var.other_account
  name             = "${var.name}-private"
  vlan             = 101
  address_family   = "ipv4"
  bgp_asn          = 65010

  # The accepter deletes nothing, so the interface has to go before the gateway
  depends_on = [aws_vpn_gateway.main]
}

resource "aws_dx_hosted_private_virtual_interface_accepter" "main" {
  virtual_interface_id = aws_dx_hosted_private_virtual_interface.main.id
  vpn_gateway_id       = aws_vpn_gateway.main.id
  tags                 = local.tags
}

resource "aws_dx_bgp_peer" "six" {
  virtual_interface_id = aws_dx_hosted_private_virtual_interface_accepter.main.id
  address_family       = "ipv6"
  bgp_asn              = 65011
}

resource "aws_dx_hosted_transit_virtual_interface" "main" {
  connection_id    = aws_dx_connection.main.id
  owner_account_id = var.other_account
  name             = "${var.name}-transit"
  vlan             = 102
  address_family   = "ipv4"
  bgp_asn          = 65010
  mtu              = 8500

  depends_on = [aws_dx_gateway.transit]
}

resource "aws_dx_hosted_transit_virtual_interface_accepter" "main" {
  virtual_interface_id = aws_dx_hosted_transit_virtual_interface.main.id
  dx_gateway_id        = aws_dx_gateway.transit.id
  tags                 = local.tags
}

resource "aws_dx_hosted_public_virtual_interface" "main" {
  connection_id         = aws_dx_connection.main.id
  owner_account_id      = var.other_account
  name                  = "${var.name}-public"
  vlan                  = 103
  address_family        = "ipv4"
  bgp_asn               = 65010
  amazon_address        = "203.0.113.1/30"
  customer_address      = "203.0.113.2/30"
  route_filter_prefixes = ["203.0.113.0/30"]
}

resource "aws_dx_hosted_public_virtual_interface_accepter" "main" {
  virtual_interface_id = aws_dx_hosted_public_virtual_interface.main.id
  tags                 = local.tags
}

# A network asks for a place behind a gateway

resource "aws_dx_gateway" "private" {
  name            = "${var.name}-private"
  amazon_side_asn = "64512"
}

resource "aws_dx_gateway_association_proposal" "main" {
  dx_gateway_id               = aws_dx_gateway.private.id
  dx_gateway_owner_account_id = aws_dx_gateway.private.owner_account_id
  associated_gateway_id       = aws_vpn_gateway.main.id
  allowed_prefixes            = ["10.45.0.0/16"]
}

resource "aws_dx_gateway_association" "main" {
  proposal_id                         = aws_dx_gateway_association_proposal.main.id
  dx_gateway_id                       = aws_dx_gateway.private.id
  associated_gateway_owner_account_id = data.aws_caller_identity.me.account_id
}

output "prefixes" { value = aws_dx_gateway_association.main.allowed_prefixes }
output "type" { value = aws_dx_gateway_association.main.associated_gateway_type }
output "peer" { value = aws_dx_bgp_peer.six.customer_address }
output "accepted" { value = aws_dx_hosted_private_virtual_interface_accepter.main.vpn_gateway_id == aws_vpn_gateway.main.id }
