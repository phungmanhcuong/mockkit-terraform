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
    condition     = join(" ", output.counts) == "1 2 1 1 1"
    error_message = "What was made is not found again."
  }
}

run "changed" {
  variables {
    changed = true
  }
  assert {
    condition     = output.model == "two" && output.speed == 100
    error_message = "The changes did not arrive."
  }
}
