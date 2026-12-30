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
    condition     = aws_networkmonitor_probe.web.vpc_id == aws_vpc.main[0].id
    error_message = "a probe knows its network"
  }

  assert {
    condition     = aws_networkmonitor_probe.ping.address_family == "IPV6"
    error_message = "a probe knows the kind of its address"
  }
}

run "changed" {
  variables {
    step = 2
  }

  assert {
    condition     = length(aws_internetmonitor_monitor.main.resources) == 2
    error_message = "a monitor can take one more network"
  }
}
