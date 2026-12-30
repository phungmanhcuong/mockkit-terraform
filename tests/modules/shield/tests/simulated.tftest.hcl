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
    condition     = data.aws_shield_protection.address.id == aws_shield_protection.address.id
    error_message = "a protection can be found by what it protects"
  }
}

run "changed" {
  variables {
    strict = true
  }

  assert {
    condition     = aws_shield_protection_group.all.aggregation == "SUM"
    error_message = "a group can count in another way"
  }
}
