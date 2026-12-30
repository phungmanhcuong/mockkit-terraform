provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  s3_use_path_style           = true
  skip_credentials_validation = true
  skip_metadata_api_check     = true
}

variables {
  name = "shop-files"
}

run "created" {}

run "a_file_can_be_stored" {
  module {
    source = "./tests/store"
  }

  variables {
    bucket = run.created.bucket
  }

  assert {
    condition     = output.text == "hello"
    error_message = "The file must come back as it was stored."
  }
}
