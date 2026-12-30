# A list of offices: sites, the lines they have, the devices in them, and how these are connected
# What belongs to transit gateways is in cloud-wan: the AWS provider sleeps for minutes when it deletes those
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

resource "aws_networkmanager_global_network" "main" {
  description = var.changed ? "new" : "old"
  tags        = local.tags
}

resource "aws_networkmanager_site" "this" {
  for_each          = toset(["berlin", "paris"])
  global_network_id = aws_networkmanager_global_network.main.id
  description       = var.changed ? "${each.key} office" : each.key
  tags              = merge(local.tags, { City = each.key })

  location {
    address   = each.key
    latitude  = "52.52"
    longitude = var.changed ? "13.41" : "13.40"
  }
}

resource "aws_networkmanager_link" "this" {
  for_each          = aws_networkmanager_site.this
  global_network_id = aws_networkmanager_global_network.main.id
  site_id           = each.value.id
  description       = "line of ${each.key}"
  type              = "broadband"
  provider_name     = var.changed ? "AnyCompany" : "Example Corp"
  tags              = local.tags

  bandwidth {
    download_speed = var.changed ? 100 : 50
    upload_speed   = 10
  }
}

resource "aws_networkmanager_device" "this" {
  for_each          = aws_networkmanager_site.this
  global_network_id = aws_networkmanager_global_network.main.id
  site_id           = each.value.id
  description       = "router of ${each.key}"
  model             = var.changed ? "two" : "one"
  serial_number     = var.changed ? null : "1234"
  type              = "router"
  vendor            = "AnyCompany"
  tags              = local.tags

  location {
    address = each.key
  }
}

resource "aws_networkmanager_link_association" "this" {
  for_each          = aws_networkmanager_device.this
  global_network_id = aws_networkmanager_global_network.main.id
  device_id         = each.value.id
  link_id           = aws_networkmanager_link.this[each.key].id
}

resource "aws_networkmanager_connection" "main" {
  global_network_id   = aws_networkmanager_global_network.main.id
  device_id           = aws_networkmanager_device.this["berlin"].id
  connected_device_id = aws_networkmanager_device.this["paris"].id
  link_id             = aws_networkmanager_link_association.this["berlin"].link_id
  connected_link_id   = aws_networkmanager_link_association.this["paris"].link_id
  description         = var.changed ? "new" : "old"
  tags                = local.tags
}

# Reading

data "aws_networkmanager_global_networks" "all" {
  tags       = { Name = var.name }
  depends_on = [aws_networkmanager_global_network.main]
}

data "aws_networkmanager_global_network" "main" {
  global_network_id = aws_networkmanager_global_network.main.id
}

data "aws_networkmanager_sites" "all" {
  global_network_id = aws_networkmanager_global_network.main.id
  depends_on        = [aws_networkmanager_site.this]
}

data "aws_networkmanager_site" "berlin" {
  global_network_id = aws_networkmanager_global_network.main.id
  site_id           = aws_networkmanager_site.this["berlin"].id
}

data "aws_networkmanager_links" "berlin" {
  global_network_id = aws_networkmanager_global_network.main.id
  site_id           = aws_networkmanager_link.this["berlin"].site_id
}

data "aws_networkmanager_link" "berlin" {
  global_network_id = aws_networkmanager_global_network.main.id
  link_id           = aws_networkmanager_link.this["berlin"].id
}

data "aws_networkmanager_devices" "berlin" {
  global_network_id = aws_networkmanager_global_network.main.id
  site_id           = aws_networkmanager_device.this["berlin"].site_id
}

data "aws_networkmanager_device" "berlin" {
  global_network_id = aws_networkmanager_global_network.main.id
  device_id         = aws_networkmanager_device.this["berlin"].id
}

data "aws_networkmanager_connections" "berlin" {
  global_network_id = aws_networkmanager_global_network.main.id
  device_id         = aws_networkmanager_connection.main.device_id
}

data "aws_networkmanager_connection" "main" {
  global_network_id = aws_networkmanager_global_network.main.id
  connection_id     = aws_networkmanager_connection.main.id
}

output "counts" {
  value = [
    length(data.aws_networkmanager_global_networks.all.ids),
    length(data.aws_networkmanager_sites.all.ids),
    length(data.aws_networkmanager_links.berlin.ids),
    length(data.aws_networkmanager_devices.berlin.ids),
    length(data.aws_networkmanager_connections.berlin.ids),
  ]
}
output "model" { value = data.aws_networkmanager_device.berlin.model }
output "speed" { value = data.aws_networkmanager_link.berlin.bandwidth[0].download_speed }
