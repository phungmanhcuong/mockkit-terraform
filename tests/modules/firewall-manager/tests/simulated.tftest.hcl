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
    condition     = aws_fms_policy.servers.arn == "arn:aws:fms:us-east-1:111122223333:policy/${aws_fms_policy.servers.id}"
    error_message = "a policy has an ARN of its region"
  }
}

run "changed" {
  variables {
    strict = true
  }

  assert {
    condition     = aws_fms_policy.servers.remediation_enabled
    error_message = "a policy can start to repair"
  }
}
