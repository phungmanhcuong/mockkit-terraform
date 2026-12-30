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
    condition     = output.same_line && output.same_gateway
    error_message = "What was made is not found again."
  }
  assert {
    condition     = output.side == "64700" && contains(output.prefixes, "10.44.0.0/16")
    error_message = "The interfaces do not know the networks behind them."
  }
}

run "changed" {
  variables {
    changed = true
  }
  assert {
    condition     = output.mtu == 9001
    error_message = "The interface was not changed."
  }
}
