# Cloud WAN: one network for all regions, its policy, and everything that can be attached to it
# The AWS provider sleeps for minutes when it makes a peering and when it deletes most things here, whatever AWS answers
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
  tags = { Name = var.name, Changed = tostring(var.changed) }
}

data "aws_availability_zones" "all" {
  state = "available"
}

# The network and its policy

resource "aws_networkmanager_global_network" "main" {
  description = var.name
}

resource "aws_networkmanager_core_network" "main" {
  global_network_id   = aws_networkmanager_global_network.main.id
  description         = var.changed ? "new" : "old"
  create_base_policy  = true
  base_policy_regions = ["us-east-1"]
  tags                = local.tags
}

data "aws_networkmanager_core_network_policy_document" "main" {
  core_network_configuration {
    asn_ranges         = ["64512-64555"]
    inside_cidr_blocks = ["10.100.0.0/16"]

    edge_locations {
      location = "us-east-1"
      asn      = "64512"
    }

    dynamic "edge_locations" {
      for_each = var.changed ? ["us-west-2"] : []
      content {
        location = edge_locations.value
      }
    }
  }

  segments {
    name = "shared"
  }

  segments {
    name                          = "prod"
    require_attachment_acceptance = false
  }

  segments {
    name                          = "dev"
    require_attachment_acceptance = false
  }

  segment_actions {
    action     = "share"
    mode       = "attachment-route"
    segment    = "shared"
    share_with = ["*"]
  }

  attachment_policies {
    rule_number     = 100
    condition_logic = "or"

    conditions {
      type = "tag-exists"
      key  = "segment"
    }

    action {
      association_method = "tag"
      tag_value_of_key   = "segment"
    }
  }
}

resource "aws_networkmanager_core_network_policy_attachment" "main" {
  core_network_id = aws_networkmanager_core_network.main.id
  policy_document = data.aws_networkmanager_core_network_policy_document.main.json
}

resource "aws_ec2_managed_prefix_list" "main" {
  name           = var.name
  address_family = "IPv4"
  max_entries    = 2
}

resource "aws_networkmanager_prefix_list_association" "main" {
  core_network_id   = aws_networkmanager_core_network_policy_attachment.main.core_network_id
  prefix_list_arn   = aws_ec2_managed_prefix_list.main.arn
  prefix_list_alias = "offices"
}

# A network that somebody has to accept, and one that moves to another segment

resource "aws_vpc" "this" {
  count      = 2
  cidr_block = "10.${count.index}.0.0/16"
}

resource "aws_subnet" "this" {
  count             = 4
  vpc_id            = aws_vpc.this[floor(count.index / 2)].id
  cidr_block        = cidrsubnet(aws_vpc.this[floor(count.index / 2)].cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.all.names[count.index % 2]
}

resource "aws_networkmanager_vpc_attachment" "accepted" {
  core_network_id = aws_networkmanager_core_network_policy_attachment.main.core_network_id
  vpc_arn         = aws_vpc.this[0].arn
  subnet_arns     = [aws_subnet.this[0].arn]
  tags            = { segment = "shared" }
}

resource "aws_networkmanager_attachment_accepter" "main" {
  attachment_id   = aws_networkmanager_vpc_attachment.accepted.id
  attachment_type = aws_networkmanager_vpc_attachment.accepted.attachment_type
}

resource "aws_networkmanager_vpc_attachment" "free" {
  core_network_id      = aws_networkmanager_core_network_policy_attachment.main.core_network_id
  vpc_arn              = aws_vpc.this[1].arn
  subnet_arns          = slice(aws_subnet.this[*].arn, 2, var.changed ? 4 : 3)
  routing_policy_label = var.changed ? "new" : "old"
  tags                 = { segment = var.changed ? "dev" : "prod" }

  options {
    appliance_mode_support = var.changed
    ipv6_support           = false
  }
}

# Tunnels in the network

resource "aws_networkmanager_connect_attachment" "main" {
  core_network_id         = aws_networkmanager_core_network_policy_attachment.main.core_network_id
  transport_attachment_id = aws_networkmanager_attachment_accepter.main.id
  edge_location           = aws_networkmanager_vpc_attachment.accepted.edge_location
  tags                    = { segment = "prod", Changed = tostring(var.changed) }

  options {
    protocol = "GRE"
  }

  lifecycle {
    ignore_changes = [routing_policy_label]
  }
}

resource "aws_networkmanager_attachment_routing_policy_label" "main" {
  core_network_id      = aws_networkmanager_core_network.main.id
  attachment_id        = aws_networkmanager_connect_attachment.main.id
  routing_policy_label = "tunnels"
}

resource "aws_networkmanager_connect_peer" "main" {
  connect_attachment_id = aws_networkmanager_attachment_routing_policy_label.main.attachment_id
  peer_address          = "10.0.0.9"
  inside_cidr_blocks    = ["169.254.10.0/29"]
  tags                  = local.tags

  bgp_options {
    peer_asn = 65001
  }
}

# Offices

resource "aws_customer_gateway" "office" {
  bgp_asn    = 65010
  ip_address = "198.51.100.7"
  type       = "ipsec.1"
}

resource "aws_vpn_connection" "office" {
  customer_gateway_id = aws_customer_gateway.office.id
  type                = "ipsec.1"
}

resource "aws_networkmanager_site_to_site_vpn_attachment" "office" {
  core_network_id    = aws_networkmanager_core_network_policy_attachment.main.core_network_id
  vpn_connection_arn = aws_vpn_connection.office.arn
  tags               = { segment = "prod", Changed = tostring(var.changed) }
}

resource "aws_networkmanager_device" "office" {
  global_network_id = aws_networkmanager_global_network.main.id
}

resource "aws_networkmanager_customer_gateway_association" "office" {
  global_network_id    = aws_networkmanager_global_network.main.id
  customer_gateway_arn = aws_customer_gateway.office.arn
  device_id            = aws_networkmanager_device.office.id

  depends_on = [aws_networkmanager_site_to_site_vpn_attachment.office]
}

# Lines

resource "aws_dx_gateway" "this" {
  for_each        = { core = "64900", transit = "64901" }
  name            = "${var.name}-${each.key}"
  amazon_side_asn = each.value
}

resource "aws_networkmanager_dx_gateway_attachment" "main" {
  core_network_id            = aws_networkmanager_core_network_policy_attachment.main.core_network_id
  direct_connect_gateway_arn = aws_dx_gateway.this["core"].arn
  edge_locations             = var.changed ? ["us-east-1", "us-west-2"] : ["us-east-1"]
  tags                       = { segment = "prod" }
}

# A transit gateway

resource "aws_ec2_transit_gateway" "main" {
  amazon_side_asn             = 64600
  transit_gateway_cidr_blocks = ["10.99.0.0/24"]
}

resource "aws_ec2_transit_gateway_policy_table" "main" {
  transit_gateway_id = aws_ec2_transit_gateway.main.id
}

resource "aws_ec2_transit_gateway_route_table" "main" {
  transit_gateway_id = aws_ec2_transit_gateway.main.id
}

resource "aws_networkmanager_transit_gateway_peering" "main" {
  core_network_id     = aws_networkmanager_core_network_policy_attachment.main.core_network_id
  transit_gateway_arn = aws_ec2_transit_gateway.main.arn
  tags                = local.tags

  depends_on = [aws_ec2_transit_gateway_policy_table.main]
}

resource "aws_ec2_transit_gateway_policy_table_association" "main" {
  transit_gateway_attachment_id   = aws_networkmanager_transit_gateway_peering.main.transit_gateway_peering_attachment_id
  transit_gateway_policy_table_id = aws_ec2_transit_gateway_policy_table.main.id
}

resource "aws_networkmanager_transit_gateway_route_table_attachment" "main" {
  peering_id                      = aws_networkmanager_transit_gateway_peering.main.id
  transit_gateway_route_table_arn = aws_ec2_transit_gateway_route_table.main.arn
  tags                            = { segment = "prod", Changed = tostring(var.changed) }

  depends_on = [aws_ec2_transit_gateway_policy_table_association.main]
}

resource "aws_networkmanager_transit_gateway_registration" "main" {
  global_network_id   = aws_networkmanager_global_network.main.id
  transit_gateway_arn = aws_ec2_transit_gateway.main.arn
}

resource "aws_ec2_transit_gateway_vpc_attachment" "main" {
  transit_gateway_id = aws_ec2_transit_gateway.main.id
  vpc_id             = aws_vpc.this[0].id
  subnet_ids         = [aws_subnet.this[1].id]
}

resource "aws_ec2_transit_gateway_connect" "main" {
  transit_gateway_id      = aws_ec2_transit_gateway.main.id
  transport_attachment_id = aws_ec2_transit_gateway_vpc_attachment.main.id
}

resource "aws_ec2_transit_gateway_connect_peer" "main" {
  transit_gateway_attachment_id = aws_ec2_transit_gateway_connect.main.id
  peer_address                  = "10.0.1.9"
  inside_cidr_blocks            = ["169.254.20.0/29"]
}

resource "aws_networkmanager_transit_gateway_connect_peer_association" "main" {
  global_network_id                = aws_networkmanager_transit_gateway_registration.main.global_network_id
  transit_gateway_connect_peer_arn = aws_ec2_transit_gateway_connect_peer.main.arn
  device_id                        = aws_networkmanager_device.office.id
}

resource "aws_dx_gateway_association" "transit" {
  dx_gateway_id         = aws_dx_gateway.this["transit"].id
  associated_gateway_id = aws_ec2_transit_gateway.main.id
  allowed_prefixes      = var.changed ? ["10.0.0.0/8", "172.16.0.0/12"] : ["10.0.0.0/8"]
}

# Reading

data "aws_networkmanager_core_network" "main" {
  core_network_id = aws_networkmanager_core_network_policy_attachment.main.core_network_id
}

data "aws_ec2_transit_gateway_dx_gateway_attachment" "main" {
  transit_gateway_id = aws_ec2_transit_gateway.main.id
  dx_gateway_id      = aws_dx_gateway_association.transit.dx_gateway_id
}

output "edges" { value = data.aws_networkmanager_core_network.main.edges[*].edge_location }
output "segments" { value = data.aws_networkmanager_core_network.main.segments[*].name }
output "accepted" { value = aws_networkmanager_attachment_accepter.main.state }
output "segment" { value = aws_networkmanager_vpc_attachment.free.segment_name }
output "asn" { value = aws_networkmanager_connect_peer.main.configuration[0].bgp_configurations[0].core_network_asn }
output "same_link" {
  value = data.aws_ec2_transit_gateway_dx_gateway_attachment.main.id == aws_dx_gateway_association.transit.transit_gateway_attachment_id
}
