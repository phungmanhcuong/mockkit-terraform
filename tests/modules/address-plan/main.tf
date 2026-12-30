# IPAM with a pool in a pool, addresses for something that is not on AWS, and a second discovery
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

variable "note" {
  type    = string
  default = "one"
}

resource "aws_vpc_ipam" "main" {
  description = var.note

  operating_regions {
    region_name = "us-east-1"
  }
}

resource "aws_vpc_ipam_scope" "lab" {
  ipam_id     = aws_vpc_ipam.main.id
  description = var.note
}

resource "aws_vpc_ipam_pool" "all" {
  address_family = "ipv4"
  ipam_scope_id  = aws_vpc_ipam_scope.lab.id
}

resource "aws_vpc_ipam_pool_cidr" "all" {
  ipam_pool_id = aws_vpc_ipam_pool.all.id
  cidr         = "10.0.0.0/8"
}

resource "aws_vpc_ipam_pool" "region" {
  address_family                    = "ipv4"
  ipam_scope_id                     = aws_vpc_ipam_scope.lab.id
  source_ipam_pool_id               = aws_vpc_ipam_pool.all.id
  locale                            = "us-east-1"
  allocation_default_netmask_length = 24
}

resource "aws_vpc_ipam_pool_cidr" "region" {
  ipam_pool_id   = aws_vpc_ipam_pool.region.id
  netmask_length = 16
  depends_on     = [aws_vpc_ipam_pool_cidr.all]
}

resource "aws_vpc" "this" {
  count             = 2
  ipv4_ipam_pool_id = aws_vpc_ipam_pool.region.id
  depends_on        = [aws_vpc_ipam_pool_cidr.region]

  ipv4_netmask_length = 24
}

resource "aws_vpc_ipam_pool_cidr_allocation" "office" {
  ipam_pool_id   = aws_vpc_ipam_pool.region.id
  netmask_length = 28
  description    = "Office"
  depends_on     = [aws_vpc_ipam_pool_cidr.region]
}

resource "aws_vpc_ipam_resource_discovery" "second" {
  description = var.note

  operating_regions {
    region_name = "us-east-1"
  }
}

output "networks" { value = aws_vpc.this[*].cidr_block }
