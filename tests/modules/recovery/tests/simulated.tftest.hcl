provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  s3_use_path_style           = true
  skip_credentials_validation = true
  skip_metadata_api_check     = true
}

variables {
  name = "shop"
}

run "created" {
  assert {
    condition     = length(aws_route53recoverycontrolconfig_cluster.main.cluster_endpoints) == 5
    error_message = "a cluster answers in five regions"
  }

  assert {
    condition     = aws_route53recoverycontrolconfig_safety_rule.one_is_on.status == "DEPLOYED"
    error_message = "a safety rule works"
  }
}

run "changed" {
  variables {
    strict = true
  }

  assert {
    condition     = aws_route53recoverycontrolconfig_safety_rule.one_is_on.wait_period_ms == 8000
    error_message = "a safety rule can change"
  }
}
