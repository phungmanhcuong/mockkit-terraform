# GuardDuty for more than one account: members, an invitation that is accepted, and the organization
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source                = "hashicorp/aws"
      version               = "~> 6.0"
      configuration_aliases = [aws.branch]
    }
  }
}

variable "branch" { type = string } # the number of the account behind aws.branch

variable "all" {
  type    = bool
  default = false
}

data "aws_caller_identity" "me" {}

resource "aws_guardduty_detector" "main" {
  enable = true
}

# --- an account that was invited, and says yes

resource "aws_guardduty_detector" "branch" {
  provider = aws.branch
  enable   = true
}

resource "aws_guardduty_member" "branch" {
  detector_id                = aws_guardduty_detector.main.id
  account_id                 = var.branch
  email                      = "branch@example.com"
  invite                     = true
  invitation_message         = "Please join"
  disable_email_notification = true

  lifecycle {
    ignore_changes = [invite]
  }
}

resource "aws_guardduty_invite_accepter" "branch" {
  provider          = aws.branch
  detector_id       = aws_guardduty_detector.branch.id
  master_account_id = data.aws_caller_identity.me.account_id
  depends_on        = [aws_guardduty_member.branch]
}

# --- an account that is only written down

resource "aws_guardduty_member" "later" {
  detector_id = aws_guardduty_detector.main.id
  account_id  = "333333333333"
  email       = "later@example.com"
}

resource "aws_guardduty_member_detector_feature" "files" {
  detector_id = aws_guardduty_detector.main.id
  account_id  = aws_guardduty_member.later.account_id
  name        = "S3_DATA_EVENTS"
  status      = var.all ? "ENABLED" : "DISABLED"
}

resource "aws_guardduty_member_detector_feature" "running" {
  detector_id = aws_guardduty_detector.main.id
  account_id  = aws_guardduty_member.later.account_id
  name        = "EKS_RUNTIME_MONITORING"
  status      = "ENABLED"

  additional_configuration {
    name   = "EKS_ADDON_MANAGEMENT"
    status = var.all ? "ENABLED" : "DISABLED"
  }
}

# --- the organization

resource "aws_guardduty_organization_admin_account" "main" {
  admin_account_id = "444444444444"
}

resource "aws_guardduty_organization_configuration" "main" {
  detector_id                      = aws_guardduty_detector.main.id
  auto_enable_organization_members = var.all ? "ALL" : "NEW"
}

resource "aws_guardduty_organization_configuration_feature" "running" {
  detector_id = aws_guardduty_organization_configuration.main.detector_id
  name        = "RUNTIME_MONITORING"
  auto_enable = var.all ? "ALL" : "NEW"

  # AWS always answers with all three, in this order
  dynamic "additional_configuration" {
    for_each = ["EKS_ADDON_MANAGEMENT", "ECS_FARGATE_AGENT_MANAGEMENT", "EC2_AGENT_MANAGEMENT"]
    content {
      name        = additional_configuration.value
      auto_enable = additional_configuration.value == "EC2_AGENT_MANAGEMENT" ? "NEW" : "NONE"
    }
  }
}

output "status" { value = aws_guardduty_member.branch.relationship_status }
