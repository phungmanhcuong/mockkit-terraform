# Smaller parts of networks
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

variable "port" {
  type    = number
  default = 443
}

resource "aws_vpc" "other" {
  cidr_block = "10.1.0.0/16"
}

resource "aws_vpc_ipv4_cidr_block_association" "more" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.2.0.0/16"
}

resource "aws_vpc_block_public_access_options" "closed" {
  internet_gateway_block_mode = "block-ingress"
}

resource "aws_vpc_block_public_access_exclusion" "open" {
  vpc_id                          = aws_vpc.main.id
  internet_gateway_exclusion_mode = "allow-egress"
}

resource "aws_ec2_subnet_cidr_reservation" "kept" {
  subnet_id        = aws_subnet.this[0].id
  cidr_block       = "10.0.0.64/28"
  reservation_type = "prefix"
}

resource "aws_security_group" "shared" {
  name   = var.name
  vpc_id = aws_vpc.main.id
}

resource "aws_vpc_security_group_vpc_association" "shared" {
  security_group_id = aws_security_group.shared.id
  vpc_id            = aws_vpc.other.id
}

resource "aws_eip" "mail" {
  domain = "vpc"
}

resource "aws_eip_domain_name" "mail" {
  allocation_id = aws_eip.mail.allocation_id
  domain_name   = "mail.example.com"
}

resource "aws_network_interface" "this" {
  count     = 2
  subnet_id = aws_subnet.this[count.index].id
}

resource "aws_ec2_network_insights_path" "way" {
  source           = aws_network_interface.this[0].id
  destination      = aws_network_interface.this[1].id
  protocol         = "tcp"
  destination_port = var.port
}

resource "aws_ec2_network_insights_analysis" "way" {
  network_insights_path_id = aws_ec2_network_insights_path.way.id
}

data "aws_ami" "linux" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2*-x86_64"]
  }
}

resource "aws_instance" "this" {
  count         = 2
  ami           = data.aws_ami.linux.id
  instance_type = "t3.micro"
  subnet_id     = aws_subnet.this[0].id
}

resource "aws_ec2_traffic_mirror_filter" "web" {
  network_services = ["amazon-dns"]
}

resource "aws_ec2_traffic_mirror_filter_rule" "web" {
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.web.id
  destination_cidr_block   = "10.0.0.0/16"
  source_cidr_block        = "0.0.0.0/0"
  rule_action              = "accept"
  rule_number              = 1
  traffic_direction        = "ingress"
  protocol                 = 6

  destination_port_range {
    from_port = var.port
    to_port   = var.port
  }
}

resource "aws_ec2_traffic_mirror_target" "copy" {
  network_interface_id = aws_instance.this[1].primary_network_interface_id
}

resource "aws_ec2_traffic_mirror_session" "copy" {
  network_interface_id     = aws_instance.this[0].primary_network_interface_id
  traffic_mirror_filter_id = aws_ec2_traffic_mirror_filter.web.id
  traffic_mirror_target_id = aws_ec2_traffic_mirror_target.copy.id
  session_number           = 1
}

output "found" { value = aws_ec2_network_insights_analysis.way.path_found }
