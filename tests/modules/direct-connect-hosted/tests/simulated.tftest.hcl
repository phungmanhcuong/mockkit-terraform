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
    condition     = output.accepted && output.type == "virtualPrivateGateway" && contains(output.prefixes, "10.45.0.0/16")
    error_message = "What was offered was not accepted."
  }
  assert {
    condition     = can(cidrhost(output.peer, 1))
    error_message = "The second neighbor has no address."
  }
}

run "changed" {
  variables {
    changed = true
  }
}
