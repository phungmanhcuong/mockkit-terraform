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
    condition     = output.found && output.zones == 3
    error_message = "a zone is not found"
  }

  assert {
    condition     = can(regex("^[0-9]+ 13 2 [0-9A-F]{64}$", output.signed))
    error_message = "the zone has no DS record"
  }
}

run "changed" {
  variables {
    ttl = 120
  }
}
