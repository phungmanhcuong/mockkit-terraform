provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  s3_use_path_style           = true
  skip_credentials_validation = true
  skip_metadata_api_check     = true
}

provider "aws" {
  alias                       = "branch"
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_metadata_api_check     = true

  assume_role {
    role_arn = "arn:aws:iam::222222222222:role/terraform"
  }
}

variables {
  branch = "222222222222"
}

run "created" {
  providers = {
    aws        = aws
    aws.branch = aws.branch
  }
}

run "changed" {
  providers = {
    aws        = aws
    aws.branch = aws.branch
  }
  variables {
    all = true
  }
  assert {
    condition     = output.status == "Enabled"
    error_message = "The account said yes, so it is a member now."
  }
}
