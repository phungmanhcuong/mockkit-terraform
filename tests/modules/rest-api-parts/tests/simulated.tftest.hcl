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
    condition = (
      output.found.key == "shop-customer" && output.found.keys == 1 && output.found.authorizers == 2 &&
      output.found.order == "{id}" && output.found.link == "AVAILABLE" && output.found.zone == "Z1UJRXOUMOOFQ8"
    )
    error_message = jsonencode(output.found)
  }

  assert {
    condition     = join(" ", output.found.paths) == "/orders/{id} /{proxy+}"
    error_message = jsonencode(output.found.paths)
  }
}

run "changed" {
  variables {
    words = "second"
    ttl   = 120
  }

  assert {
    condition     = output.found.policy == "198.51.100.0/24"
    error_message = "the change was not made"
  }
}
