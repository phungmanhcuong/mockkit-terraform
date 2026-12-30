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
    condition     = output.found.name == "shop-first" && output.found.sockets == 1 && output.found.paths == "/orders/{id}"
    error_message = jsonencode(output.found)
  }

  assert {
    condition     = startswith(output.found.chat, "wss://") && output.found.link == "shop-first"
    error_message = jsonencode(output.found)
  }
}

run "changed" {
  variables {
    words = "second"
    limit = 20
  }

  assert {
    condition     = output.found.name == "shop-second" && output.found.link == "shop-second"
    error_message = jsonencode(output.found)
  }
}
