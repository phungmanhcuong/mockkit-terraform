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
    condition     = output.found
    error_message = "an accelerator is found by its name"
  }

  assert {
    condition     = output.families == 2 && strcontains(output.names[1], "dualstack")
    error_message = "a dual stack accelerator has addresses and a name of both kinds"
  }
}

run "changed" {
  variables {
    step = 2
  }

  assert {
    condition     = aws_globalaccelerator_endpoint_group.web.traffic_dial_percentage == 100
    error_message = "the share of the traffic can change"
  }

  assert {
    condition     = length(aws_globalaccelerator_cross_account_attachment.shared.principals) == 2
    error_message = "another account can be added"
  }
}
