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
    condition     = join(" ", output.segments) == "shared prod dev" && join(" ", output.edges) == "us-east-1"
    error_message = "The network is not the one of the policy."
  }
  assert {
    condition     = output.accepted == "AVAILABLE" && output.segment == "prod" && output.asn == 64512 && output.same_link
    error_message = "The attachments are not where they belong."
  }
}

run "changed" {
  variables {
    changed = true
  }
  assert {
    condition     = join(" ", output.edges) == "us-east-1 us-west-2"
    error_message = "The new region is missing."
  }
}
