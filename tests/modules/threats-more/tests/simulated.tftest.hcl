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
    condition     = output.same && !output.findings
    error_message = "The detector must be found, and it must be silent."
  }
}

run "changed" {
  variables {
    strict = true
  }
}
