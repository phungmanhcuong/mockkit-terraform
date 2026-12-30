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
    condition     = length(data.aws_route53profiles_profiles.all.profiles) == 1
    error_message = "the profile is in the list"
  }

  assert {
    condition     = data.aws_route53profiles_profile.main.name == "shop"
    error_message = "the profile can be found"
  }
}

run "changed" {
  variables {
    step = 2
  }

  assert {
    condition     = aws_route53profiles_resource_association.firewall.resource_properties == "{\"priority\":102}"
    error_message = "the rule group gets another place"
  }
}
