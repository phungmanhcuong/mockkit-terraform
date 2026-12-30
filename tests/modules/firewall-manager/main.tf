# Firewall Manager. AWS needs an organization for it, the mock is satisfied with one account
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

resource "aws_fms_admin_account" "main" {}

resource "aws_vpc" "main" {
  cidr_block = "10.71.0.0/16"
}

resource "aws_security_group" "standard" {
  name   = "${var.name}-standard"
  vpc_id = aws_vpc.main.id
}

resource "aws_fms_resource_set" "main" {
  resource_set {
    name               = var.name
    description        = "the firewalls of the shop"
    resource_type_list = ["AWS::NetworkFirewall::Firewall"]
  }
  tags = { name = var.name }

  depends_on = [aws_fms_admin_account.main]
}

# the provider makes a new set for every change, so a set that a policy uses cannot change
resource "aws_fms_resource_set" "spare" {
  resource_set {
    name               = "${var.name}-spare"
    description        = var.strict ? "all firewalls" : "some firewalls"
    resource_type_list = ["AWS::NetworkFirewall::Firewall"]
  }

  depends_on = [aws_fms_admin_account.main]
}

# the same security group on every server
resource "aws_fms_policy" "servers" {
  name                               = "${var.name}-servers"
  description                        = "the standard group"
  resource_type                      = "AWS::EC2::Instance"
  exclude_resource_tags              = false
  remediation_enabled                = var.strict
  delete_unused_fm_managed_resources = false
  delete_all_policy_resources        = true
  resource_tags                      = var.strict ? { kind = "web", part = "shop" } : { kind = "web" }

  include_map {
    account = ["111122223333"]
  }

  security_service_policy_data {
    type = "SECURITY_GROUPS_COMMON"
    managed_service_data = jsonencode({
      type                                     = "SECURITY_GROUPS_COMMON"
      revertManualSecurityGroupChanges         = true
      exclusiveResourceSecurityGroupManagement = false
      securityGroups                           = [{ id = aws_security_group.standard.id }]
    })
  }

  tags = { strict = var.strict }

  depends_on = [aws_fms_admin_account.main]
}

# a web ACL for everything on the web, written as a list of types
resource "aws_fms_policy" "web" {
  name                  = "${var.name}-web"
  resource_type_list    = ["AWS::ApiGateway::Stage", "AWS::ElasticLoadBalancingV2::LoadBalancer"]
  exclude_resource_tags = false

  security_service_policy_data {
    type = "WAFV2"
    managed_service_data = jsonencode({
      type                  = "WAFV2"
      preProcessRuleGroups  = []
      postProcessRuleGroups = []
      defaultAction         = { type = "ALLOW" }

      overrideCustomerWebACLAssociation = false
    })
  }

  depends_on = [aws_fms_admin_account.main]
}

# rules of a network ACL that every subnet must have
resource "aws_fms_policy" "subnets" {
  name                  = "${var.name}-subnets"
  resource_type         = "AWS::EC2::Subnet"
  exclude_resource_tags = false

  security_service_policy_data {
    type = "NETWORK_ACL_COMMON"
    policy_option {
      network_acl_common_policy {
        network_acl_entry_set {
          force_remediate_for_first_entries = true
          force_remediate_for_last_entries  = false

          first_entry {
            egress      = false
            protocol    = "6"
            rule_action = "deny"
            cidr_block  = "0.0.0.0/0"
            port_range {
              from = 22
              to   = 22
            }
          }
        }
      }
    }
  }

  depends_on = [aws_fms_admin_account.main]
}

# firewalls that exist already
resource "aws_fms_policy" "firewalls" {
  name                  = "${var.name}-firewalls"
  resource_type         = "AWS::NetworkFirewall::Firewall"
  exclude_resource_tags = false
  resource_set_ids      = [aws_fms_resource_set.main.id]

  security_service_policy_data {
    type = "IMPORT_NETWORK_FIREWALL"
    managed_service_data = jsonencode({
      type = "IMPORT_NETWORK_FIREWALL"
    })
  }
}
