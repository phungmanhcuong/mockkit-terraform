# Cognito beside the simple pool: triggers, text messages, other providers, risks, logs, and rights on AWS
terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "name" { type = string }

variable "strict" {
  type    = bool
  default = false
}

data "aws_caller_identity" "me" {}
data "aws_region" "here" {}

# --- what the pool uses

resource "aws_s3_bucket" "code" {
  bucket = "${var.name}-pool-code"
}

resource "aws_s3_object" "code" { # app.py, which gives back the event
  bucket         = aws_s3_bucket.code.id
  key            = "code.zip"
  content_base64 = "UEsDBBQAAAAAAAAAIVy0CHBpLgAAAC4AAAAGAAAAYXBwLnB5ZGVmIGhhbmRsZXIoZXZlbnQsIGNvbnRleHQpOgogICAgcmV0dXJuIGV2ZW50ClBLAQIUAxQAAAAAAAAAIVy0CHBpLgAAAC4AAAAGAAAAAAAAAAAAAACAAQAAAABhcHAucHlQSwUGAAAAAAEAAQA0AAAAUgAAAAAA"
}

resource "aws_iam_role" "function" {
  name = "${var.name}-function"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_lambda_function" "trigger" {
  function_name = "${var.name}-trigger"
  role          = aws_iam_role.function.arn
  runtime       = "python3.13"
  handler       = "app.handler"
  s3_bucket     = aws_s3_object.code.bucket
  s3_key        = aws_s3_object.code.key
}

resource "aws_lambda_permission" "pool" {
  statement_id  = "cognito"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.trigger.function_name
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = aws_cognito_user_pool.main.arn
}

resource "aws_kms_key" "codes" {
  description             = "Codes on their way to a customer"
  deletion_window_in_days = 7
}

resource "aws_iam_role" "texts" {
  name = "${var.name}-texts"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "cognito-idp.amazonaws.com" }
      Condition = { StringEquals = { "sts:ExternalId" = var.name } }
    }]
  })
}

resource "aws_iam_role_policy" "texts" {
  role   = aws_iam_role.texts.id
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sns:Publish", Resource = "*" }] })
}

# --- the pool

resource "aws_cognito_user_pool" "main" {
  name                       = var.name
  alias_attributes           = ["email", "preferred_username"]
  auto_verified_attributes   = ["email", "phone_number"]
  mfa_configuration          = var.strict ? "ON" : "OPTIONAL"
  user_pool_tier             = "PLUS"
  sms_authentication_message = "Your code is {####}"
  tags                       = { strict = var.strict }

  username_configuration { case_sensitive = false }

  admin_create_user_config {
    allow_admin_create_user_only = var.strict
    invite_message_template {
      email_subject = "Welcome"
      email_message = "Your name is {username} and your password is {####}"
      sms_message   = "Your name is {username} and your password is {####}"
    }
  }

  verification_message_template {
    default_email_option  = "CONFIRM_WITH_LINK"
    email_subject_by_link = "Please confirm"
    email_message_by_link = "Click {##here##}"
  }

  sms_configuration {
    external_id    = var.name
    sns_caller_arn = aws_iam_role.texts.arn
    sns_region     = data.aws_region.here.region
  }

  software_token_mfa_configuration { enabled = true }

  user_attribute_update_settings {
    attributes_require_verification_before_update = ["email"]
  }

  device_configuration {
    challenge_required_on_new_device      = true
    device_only_remembered_on_user_prompt = var.strict
  }

  user_pool_add_ons { advanced_security_mode = var.strict ? "ENFORCED" : "AUDIT" }

  password_policy {
    minimum_length                   = 10
    password_history_size            = 3
    require_lowercase                = true
    require_numbers                  = true
    require_symbols                  = var.strict
    require_uppercase                = true
    temporary_password_validity_days = 7
  }

  lambda_config {
    pre_sign_up          = aws_lambda_function.trigger.arn
    post_confirmation    = var.strict ? aws_lambda_function.trigger.arn : null
    pre_token_generation = aws_lambda_function.trigger.arn
    kms_key_id           = aws_kms_key.codes.arn

    custom_email_sender {
      lambda_arn     = aws_lambda_function.trigger.arn
      lambda_version = "V1_0"
    }
  }

  schema {
    name                = "email"
    attribute_data_type = "String"
    required            = true
    mutable             = true

    string_attribute_constraints {
      min_length = 5
      max_length = 200
    }
  }

  schema {
    name                = "points"
    attribute_data_type = "Number"
    mutable             = true

    number_attribute_constraints {
      min_value = 0
      max_value = 1000
    }
  }

  dynamic "schema" {
    for_each = var.strict ? ["checked"] : []
    content {
      name                     = schema.value
      attribute_data_type      = "Boolean"
      mutable                  = true
      developer_only_attribute = false
    }
  }

  depends_on = [aws_iam_role_policy.texts]
}

# --- a pool that says nothing, and one without passwords

resource "aws_cognito_user_pool" "plain" {
  name = "${var.name}-plain"
}

resource "aws_cognito_user_pool" "keys" {
  name                = "${var.name}-keys"
  deletion_protection = "INACTIVE"
  user_pool_tier      = var.strict ? "PLUS" : "ESSENTIALS"

  sign_in_policy { allowed_first_auth_factors = ["PASSWORD", "WEB_AUTHN"] }

  web_authn_configuration {
    relying_party_id  = "shop.example.com"
    user_verification = "preferred"
  }
}

# --- other places to sign in

resource "aws_cognito_identity_provider" "google" {
  user_pool_id  = aws_cognito_user_pool.main.id
  provider_name = "Google"
  provider_type = "Google"

  provider_details = {
    client_id        = "123.apps.googleusercontent.com"
    client_secret    = "not-a-secret"
    authorize_scopes = var.strict ? "email" : "email profile"
  }

  attribute_mapping = {
    email    = "email"
    username = "sub"
  }

  lifecycle { # AWS adds these
    ignore_changes = [
      provider_details["attributes_url"],
      provider_details["attributes_url_add_attributes"],
      provider_details["authorize_url"],
      provider_details["oidc_issuer"],
      provider_details["token_request_method"],
      provider_details["token_url"],
    ]
  }
}

resource "aws_cognito_identity_provider" "company" {
  user_pool_id    = aws_cognito_user_pool.main.id
  provider_name   = "Company"
  provider_type   = "SAML"
  idp_identifiers = ["company.example.com"]

  provider_details = {
    MetadataURL = "https://login.example.com/metadata.xml"
    IDPSignout  = var.strict
  }

  attribute_mapping = { email = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress" }
}

resource "aws_cognito_identity_provider" "partner" {
  user_pool_id  = aws_cognito_user_pool.main.id
  provider_name = "Partner"
  provider_type = "OIDC"

  provider_details = {
    client_id                     = "shop"
    client_secret                 = "not-a-secret"
    attributes_request_method     = "GET"
    oidc_issuer                   = "https://partner.example.com"
    authorize_scopes              = "openid email"
    attributes_url_add_attributes = "false"
  }
}

# --- programs

resource "aws_cognito_resource_server" "api" {
  user_pool_id = aws_cognito_user_pool.main.id
  identifier   = "https://api.example.com"
  name         = var.strict ? "Api (strict)" : "Api"

  dynamic "scope" {
    for_each = var.strict ? ["read"] : ["read", "write"]
    content {
      scope_name        = scope.value
      scope_description = "To ${scope.value}"
    }
  }
}

resource "aws_cognito_user_pool_client" "machine" {
  name                                 = "${var.name}-machine"
  user_pool_id                         = aws_cognito_user_pool.main.id
  generate_secret                      = true
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["client_credentials"]
  allowed_oauth_scopes                 = ["${aws_cognito_resource_server.api.identifier}/read"]
}

resource "aws_cognito_user_pool_client" "web" {
  name                                 = "${var.name}-web"
  user_pool_id                         = aws_cognito_user_pool.main.id
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email"]
  callback_urls                        = ["https://shop.example.com/back", "http://localhost:3000"]
  logout_urls                          = ["https://shop.example.com"]
  default_redirect_uri                 = "https://shop.example.com/back"
  read_attributes                      = ["email", "custom:points"]
  write_attributes                     = ["email"]
  explicit_auth_flows                  = ["ALLOW_USER_SRP_AUTH"]
  enable_token_revocation              = var.strict
  id_token_validity                    = var.strict ? 10 : 30

  token_validity_units { id_token = "minutes" }

  refresh_token_rotation {
    feature                    = "ENABLED"
    retry_grace_period_seconds = 10
  }

  supported_identity_providers = [
    "COGNITO",
    aws_cognito_identity_provider.google.provider_name,
    aws_cognito_identity_provider.company.provider_name,
  ]
}

resource "aws_cognito_user_pool_client" "plain" {
  name         = "${var.name}-plain"
  user_pool_id = aws_cognito_user_pool.plain.id
}

# --- people

resource "aws_cognito_user_group" "staff" {
  name         = "staff"
  user_pool_id = aws_cognito_user_pool.main.id
  description  = var.strict ? "People who work here" : "Staff"
  role_arn     = aws_iam_role.customer.arn
}

resource "aws_cognito_user" "bo" {
  user_pool_id = aws_cognito_user_pool.main.id
  username     = "bo"
  password     = "Not-a-secret-1"
  enabled      = !var.strict

  attributes = {
    email          = "bo@example.com"
    email_verified = true
    points         = var.strict ? 5 : 1
  }
}

# --- risks and logs

resource "aws_cognito_risk_configuration" "main" {
  user_pool_id = aws_cognito_user_pool.main.id

  compromised_credentials_risk_configuration {
    actions { event_action = var.strict ? "BLOCK" : "NO_ACTION" }
  }

  account_takeover_risk_configuration {
    notify_configuration {
      from       = "safe@example.com"
      source_arn = "arn:aws:ses:${data.aws_region.here.region}:${data.aws_caller_identity.me.account_id}:identity/example.com"
      block_email {
        subject   = "Blocked"
        html_body = "<p>Blocked</p>"
        text_body = "Blocked"
      }
    }
    actions {
      high_action {
        event_action = "BLOCK"
        notify       = true
      }
    }
  }
}

resource "aws_cognito_risk_configuration" "web" {
  user_pool_id = aws_cognito_user_pool.main.id
  client_id    = aws_cognito_user_pool_client.web.id

  risk_exception_configuration {
    blocked_ip_range_list = ["198.51.100.0/24"]
    skipped_ip_range_list = var.strict ? null : ["192.0.2.0/24"]
  }
}

resource "aws_cloudwatch_log_group" "pool" {
  name = "/${var.name}/pool"
}

resource "aws_s3_bucket" "logs" {
  bucket = "${var.name}-pool-logs"
}

resource "aws_cognito_log_delivery_configuration" "main" {
  user_pool_id = aws_cognito_user_pool.main.id

  log_configurations {
    event_source = "userNotification"
    log_level    = "ERROR"
    cloud_watch_logs_configuration { log_group_arn = aws_cloudwatch_log_group.pool.arn }
  }

  dynamic "log_configurations" {
    for_each = var.strict ? [1] : []
    content {
      event_source = "userAuthEvents"
      log_level    = "INFO"
      s3_configuration { bucket_arn = aws_s3_bucket.logs.arn }
    }
  }
}

# --- rights on AWS

resource "aws_cognito_identity_pool" "main" {
  identity_pool_name               = "${var.name} customers"
  allow_unauthenticated_identities = var.strict ? false : true
  allow_classic_flow               = true
  developer_provider_name          = "login.shop"
  supported_login_providers        = { "accounts.google.com" = "123.apps.googleusercontent.com" }
  tags                             = { strict = var.strict }

  cognito_identity_providers {
    client_id               = aws_cognito_user_pool_client.web.id
    provider_name           = aws_cognito_user_pool.main.endpoint
    server_side_token_check = var.strict
  }
}

resource "aws_iam_role" "customer" {
  name = "${var.name}-customer"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"]
      Principal = { Federated = "cognito-identity.amazonaws.com" }
    }]
  })
}

resource "aws_cognito_identity_pool_roles_attachment" "main" {
  identity_pool_id = aws_cognito_identity_pool.main.id
  roles            = { authenticated = aws_iam_role.customer.arn }

  role_mapping {
    identity_provider         = "${aws_cognito_user_pool.main.endpoint}:${aws_cognito_user_pool_client.web.id}"
    ambiguous_role_resolution = var.strict ? "Deny" : "AuthenticatedRole"
    type                      = "Rules"

    mapping_rule {
      claim      = "custom:points"
      match_type = "Equals"
      value      = "1000"
      role_arn   = aws_iam_role.customer.arn
    }
  }
}

resource "aws_cognito_identity_pool_provider_principal_tag" "main" {
  identity_pool_id       = aws_cognito_identity_pool.main.id
  identity_provider_name = aws_cognito_user_pool.main.endpoint
  use_defaults           = false
  principal_tags         = var.strict ? { points = "custom:points" } : { points = "custom:points", email = "email" }
}

ephemeral "aws_cognito_identity_openid_token_for_developer_identity" "bo" {
  identity_pool_id = aws_cognito_identity_pool.main.id
  logins           = { "login.shop" = "bo" }
}

# --- reading all of it

data "aws_cognito_user_pools" "found" {
  name       = var.name
  depends_on = [aws_cognito_user_pool.main]
}

data "aws_cognito_user_pool" "main" {
  user_pool_id = aws_cognito_user_pool.main.id
}

data "aws_cognito_user_pool_clients" "main" {
  user_pool_id = aws_cognito_user_pool.main.id
  depends_on   = [aws_cognito_user_pool_client.web, aws_cognito_user_pool_client.machine]
}

data "aws_cognito_user_pool_client" "web" {
  user_pool_id = aws_cognito_user_pool.main.id
  client_id    = aws_cognito_user_pool_client.web.id
}

data "aws_cognito_user_group" "staff" {
  user_pool_id = aws_cognito_user_pool.main.id
  name         = aws_cognito_user_group.staff.name
}

data "aws_cognito_user_groups" "all" {
  user_pool_id = aws_cognito_user_pool.main.id
  depends_on   = [aws_cognito_user_group.staff]
}

data "aws_cognito_user_pool_signing_certificate" "main" {
  user_pool_id = aws_cognito_user_pool.main.id
}

data "aws_cognito_identity_pool" "main" {
  identity_pool_name = aws_cognito_identity_pool.main.identity_pool_name
}

output "found" {
  value = (
    contains(data.aws_cognito_user_pools.found.ids, aws_cognito_user_pool.main.id) &&
    length(data.aws_cognito_user_pool_clients.main.client_ids) == 2 &&
    length(data.aws_cognito_user_groups.all.groups) == 1 &&
    data.aws_cognito_identity_pool.main.id == aws_cognito_identity_pool.main.id
  )
}
