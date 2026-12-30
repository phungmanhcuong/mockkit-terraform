# The pages for signing in: a domain of AWS, an own domain, and how they look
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

variable "dark" {
  type    = bool
  default = false
}

resource "aws_cognito_user_pool" "main" {
  name = var.name
}

resource "aws_cognito_user_pool_client" "web" {
  count        = 2
  name         = "${var.name}-${count.index}"
  user_pool_id = aws_cognito_user_pool.main.id
}

# --- a domain of AWS

resource "aws_cognito_user_pool_domain" "simple" {
  domain                = var.name
  user_pool_id          = aws_cognito_user_pool.main.id
  managed_login_version = var.dark ? 2 : 1
}

# --- an own domain: it needs a certificate. Its DNS is somewhere else

resource "aws_acm_certificate" "login" { # on AWS also wait for aws_acm_certificate_validation
  domain_name       = "login.${var.name}.example.com"
  validation_method = "DNS"
}

resource "aws_cognito_user_pool_domain" "own" {
  domain                = aws_acm_certificate.login.domain_name
  certificate_arn       = aws_acm_certificate.login.arn
  user_pool_id          = aws_cognito_user_pool.main.id
  managed_login_version = 2
}

# --- how they look: the old way, and the new one

resource "aws_cognito_user_pool_ui_customization" "all" {
  user_pool_id = aws_cognito_user_pool_domain.simple.user_pool_id
  css          = ".label-customizable {font-weight: ${var.dark ? 700 : 400};}"
  image_file   = base64encode("a picture")
}

resource "aws_cognito_managed_login_branding" "plain" {
  user_pool_id                = aws_cognito_user_pool.main.id
  client_id                   = aws_cognito_user_pool_client.web[0].id
  use_cognito_provided_values = true
}

resource "aws_cognito_managed_login_branding" "own" {
  user_pool_id = aws_cognito_user_pool.main.id
  client_id    = aws_cognito_user_pool_client.web[1].id

  settings = jsonencode({
    categories = { global = { colorSchemeMode = var.dark ? "DARK" : "LIGHT" } }
  })

  asset {
    bytes      = base64encode("<svg xmlns='http://www.w3.org/2000/svg'/>")
    category   = "FORM_LOGO"
    color_mode = "LIGHT"
    extension  = "SVG"
  }
}

# --- a program of another service, that is taken over. Here made by hand: OpenSearch needs minutes for a domain

resource "aws_cognito_user_pool_client" "search" {
  name         = "AmazonOpenSearchService-${var.name}-1"
  user_pool_id = aws_cognito_user_pool.main.id

  lifecycle { ignore_changes = all }
}

resource "aws_cognito_managed_user_pool_client" "search" {
  name_prefix            = "AmazonOpenSearchService-${var.name}"
  user_pool_id           = aws_cognito_user_pool.main.id
  refresh_token_validity = var.dark ? 5 : 10
  depends_on             = [aws_cognito_user_pool_client.search]
}

output "address" { value = aws_cognito_user_pool_domain.own.cloudfront_distribution }
