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
    condition     = output.own_rules == 1 && output.addresses == 2 && output.open == "ENABLED"
    error_message = "something of the Resolver is not found"
  }
}

run "changed" {
  variables {
    strict = true
  }

  assert {
    condition     = output.addresses == 3 && output.open == "DISABLED"
    error_message = "the changes have not arrived"
  }
}
