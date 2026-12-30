# GuardDuty beside the detector: features, lists of bad addresses, findings in a bucket, malware in uploads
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

data "aws_caller_identity" "me" {}

resource "aws_guardduty_detector" "main" {
  enable = true
  tags   = { strict = var.strict }
}

resource "aws_guardduty_detector_feature" "running" {
  detector_id = aws_guardduty_detector.main.id
  name        = "RUNTIME_MONITORING"
  status      = var.strict ? "ENABLED" : "DISABLED"

  # AWS always answers with all three, in this order
  dynamic "additional_configuration" {
    for_each = ["EKS_ADDON_MANAGEMENT", "ECS_FARGATE_AGENT_MANAGEMENT", "EC2_AGENT_MANAGEMENT"]
    content {
      name   = additional_configuration.value
      status = var.strict && additional_configuration.value != "EKS_ADDON_MANAGEMENT" ? "ENABLED" : "DISABLED"
    }
  }
}

resource "aws_s3_bucket" "files" {
  bucket        = "${var.name}-files"
  force_destroy = true
}

resource "aws_s3_object" "bad" {
  bucket  = aws_s3_bucket.files.id
  key     = "bad.txt"
  content = "198.51.100.0/24\n"
}

resource "aws_guardduty_threatintelset" "bad" {
  detector_id = aws_guardduty_detector.main.id
  name        = var.strict ? "very-bad" : "bad"
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_object.bad.bucket}/${aws_s3_object.bad.key}"
  activate    = true
  tags        = { strict = var.strict }
}

resource "aws_guardduty_ipset" "offices" {
  detector_id = aws_guardduty_detector.main.id
  name        = "offices"
  format      = "TXT"
  location    = "https://${aws_s3_bucket.files.bucket_regional_domain_name}/${aws_s3_object.bad.key}"
  activate    = !var.strict
}

resource "aws_guardduty_filter" "medium" {
  detector_id = aws_guardduty_detector.main.id
  name        = "medium"
  description = "What we look at once a week"
  action      = var.strict ? "NOOP" : "ARCHIVE"
  rank        = 1

  finding_criteria {
    criterion {
      field                 = "severity"
      greater_than_or_equal = "4"
      less_than             = var.strict ? "6" : "7"
    }
    criterion {
      field      = "accountId"
      not_equals = [data.aws_caller_identity.me.account_id]
    }
    criterion {
      field        = "updatedAt"
      greater_than = "2026-01-01T00:00:00Z"
    }
  }
}

# --- findings in a bucket

data "aws_iam_policy_document" "bucket" {
  statement {
    actions   = ["s3:PutObject", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.files.arn, "${aws_s3_bucket.files.arn}/*"]
    principals {
      type        = "Service"
      identifiers = ["guardduty.amazonaws.com"]
    }
  }
}

resource "aws_s3_bucket_policy" "files" {
  bucket = aws_s3_bucket.files.id
  policy = data.aws_iam_policy_document.bucket.json
}

data "aws_iam_policy_document" "key" {
  statement {
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.me.account_id}:root"]
    }
  }
  statement {
    actions   = ["kms:GenerateDataKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["guardduty.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "findings" {
  description             = "Findings of GuardDuty"
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.key.json
}

resource "aws_guardduty_publishing_destination" "files" {
  detector_id     = aws_guardduty_detector.main.id
  destination_arn = var.strict ? "${aws_s3_bucket.files.arn}/strict" : aws_s3_bucket.files.arn
  kms_key_arn     = aws_kms_key.findings.arn
  tags            = { strict = var.strict }
  depends_on      = [aws_s3_bucket_policy.files]
}

# --- malware in uploads

resource "aws_iam_role" "scan" {
  name = "${var.name}-scan"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "malware-protection-plan.guardduty.amazonaws.com" }
    }]
  })
}

resource "aws_guardduty_malware_protection_plan" "uploads" {
  role = aws_iam_role.scan.arn

  protected_resource {
    s3_bucket {
      bucket_name     = aws_s3_bucket.files.id
      object_prefixes = var.strict ? ["uploads/", "mail/"] : ["uploads/"]
    }
  }

  actions {
    tagging { status = "ENABLED" }
  }

  tags = { strict = var.strict }
}

data "aws_guardduty_detector" "found" {
  depends_on = [aws_guardduty_detector_feature.running]
}

data "aws_guardduty_finding_ids" "all" {
  detector_id = aws_guardduty_detector.main.id
}

output "same" { value = data.aws_guardduty_detector.found.id == aws_guardduty_detector.main.id }
output "findings" { value = data.aws_guardduty_finding_ids.all.has_findings }
