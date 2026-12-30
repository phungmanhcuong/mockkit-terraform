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
    condition     = length(distinct(output.networks)) == 2 && alltrue([for n in output.networks : startswith(n, "10.0.")])
    error_message = "Each network gets addresses of its own from the pool."
  }
}

run "changed" {
  variables {
    note = "two"
  }
}
