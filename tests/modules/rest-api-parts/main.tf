# REST APIs (API Gateway), all the parts that network-services/rest-api does not have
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

variable "words" {
  type    = string
  default = "first"
}

variable "ttl" {
  type    = number
  default = 60
}

data "aws_region" "current" {}
data "aws_caller_identity" "me" {}

locals {
  function = "arn:aws:lambda:${data.aws_region.current.region}:${data.aws_caller_identity.me.account_id}:function:${var.name}"
  invoke   = "arn:aws:apigateway:${data.aws_region.current.region}:lambda:path/2015-03-31/functions/${local.function}/invocations"
}

# --- the account may write logs
resource "aws_iam_role" "logs" {
  name = "${var.name}-logs"

  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "apigateway.amazonaws.com" } }]
  })
}

resource "aws_api_gateway_account" "main" {
  cloudwatch_role_arn = aws_iam_role.logs.arn
}

resource "aws_cloudwatch_log_group" "requests" {
  name              = "/api/${var.name}"
  retention_in_days = 1
}

# --- an API with everything
resource "aws_api_gateway_rest_api" "main" {
  name                         = var.name
  description                  = var.words
  api_key_source               = "HEADER"
  binary_media_types           = var.words == "first" ? ["image/png"] : ["image/png", "application/pdf"]
  minimum_compression_size     = 1024
  disable_execute_api_endpoint = var.words != "first"
  tags                         = { words = var.words }

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_rest_api_policy" "main" {
  rest_api_id = aws_api_gateway_rest_api.main.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "execute-api:Invoke"
      Resource  = "${aws_api_gateway_rest_api.main.execution_arn}/*"
      Condition = { IpAddress = { "aws:SourceIp" = var.words == "first" ? "192.0.2.0/24" : "198.51.100.0/24" } }
    }]
  })
}

resource "aws_api_gateway_authorizer" "token" {
  rest_api_id                      = aws_api_gateway_rest_api.main.id
  name                             = "token"
  type                             = "TOKEN"
  authorizer_uri                   = local.invoke
  authorizer_result_ttl_in_seconds = var.ttl
  identity_validation_expression   = "Bearer .*"
}

resource "aws_api_gateway_authorizer" "users" {
  rest_api_id   = aws_api_gateway_rest_api.main.id
  name          = "users"
  type          = "COGNITO_USER_POOLS"
  provider_arns = ["arn:aws:cognito-idp:us-east-1:${data.aws_caller_identity.me.account_id}:userpool/us-east-1_Example12"]
}

resource "aws_api_gateway_model" "order" {
  rest_api_id  = aws_api_gateway_rest_api.main.id
  name         = "Order"
  description  = var.words
  content_type = "application/json"
  schema       = jsonencode({ type = "object", title = var.words })
}

resource "aws_api_gateway_request_validator" "main" {
  rest_api_id           = aws_api_gateway_rest_api.main.id
  name                  = var.words
  validate_request_body = true
}

resource "aws_api_gateway_resource" "orders" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  parent_id   = aws_api_gateway_rest_api.main.root_resource_id
  path_part   = var.words == "first" ? "orders" : "sales"
}

resource "aws_api_gateway_resource" "all" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  parent_id   = aws_api_gateway_resource.orders.id
  path_part   = "{proxy+}"
}

resource "aws_api_gateway_method" "create" {
  rest_api_id          = aws_api_gateway_rest_api.main.id
  resource_id          = aws_api_gateway_resource.orders.id
  http_method          = "POST"
  authorization        = "COGNITO_USER_POOLS"
  authorizer_id        = aws_api_gateway_authorizer.users.id
  authorization_scopes = var.words == "first" ? ["orders/write"] : ["orders/write", "orders/all"]
  request_validator_id = aws_api_gateway_request_validator.main.id
  operation_name       = var.words

  request_models     = { "application/json" = aws_api_gateway_model.order.name }
  request_parameters = { "method.request.header.X-Trace" = var.words == "first", "method.request.querystring.page" = false }
}

resource "aws_api_gateway_method_response" "create" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  resource_id = aws_api_gateway_resource.orders.id
  http_method = aws_api_gateway_method.create.http_method
  status_code = "200"

  response_models     = { "application/json" = "Empty" }
  response_parameters = { "method.response.header.X-Words" = var.words == "first" }
}

resource "aws_api_gateway_integration" "create" {
  rest_api_id             = aws_api_gateway_rest_api.main.id
  resource_id             = aws_api_gateway_resource.orders.id
  http_method             = aws_api_gateway_method.create.http_method
  type                    = "AWS"
  integration_http_method = "POST"
  uri                     = local.invoke
  content_handling        = "CONVERT_TO_TEXT"
  passthrough_behavior    = "WHEN_NO_TEMPLATES"
  timeout_milliseconds    = var.words == "first" ? 5000 : 6000
  cache_key_parameters    = var.words == "first" ? ["method.request.querystring.page"] : []
  request_parameters      = { "integration.request.header.X-Words" = "'${var.words}'" }
  request_templates       = { "application/json" = "$input.json('$')", "text/xml" = var.words }
}

resource "aws_api_gateway_integration_response" "create" {
  rest_api_id         = aws_api_gateway_rest_api.main.id
  resource_id         = aws_api_gateway_resource.orders.id
  http_method         = aws_api_gateway_method.create.http_method
  status_code         = aws_api_gateway_method_response.create.status_code
  selection_pattern   = ""
  response_parameters = { "method.response.header.X-Words" = "'${var.words}'" }
  response_templates  = { "application/json" = "" }
  depends_on          = [aws_api_gateway_integration.create]
}

resource "aws_api_gateway_method" "all" {
  rest_api_id        = aws_api_gateway_rest_api.main.id
  resource_id        = aws_api_gateway_resource.all.id
  http_method        = "ANY"
  authorization      = var.words == "first" ? "CUSTOM" : "AWS_IAM"
  authorizer_id      = var.words == "first" ? aws_api_gateway_authorizer.token.id : null
  request_parameters = { "method.request.path.proxy" = true }
}

resource "aws_api_gateway_integration" "all" {
  rest_api_id             = aws_api_gateway_rest_api.main.id
  resource_id             = aws_api_gateway_resource.all.id
  http_method             = aws_api_gateway_method.all.http_method
  type                    = "HTTP_PROXY"
  integration_http_method = "ANY"
  uri                     = "http://inside.example.com/{proxy}"
  connection_type         = "VPC_LINK"
  connection_id           = aws_api_gateway_vpc_link.main.id
  request_parameters      = { "integration.request.path.proxy" = "method.request.path.proxy" }

  tls_config {
    insecure_skip_verification = var.words == "first"
  }
}

resource "aws_api_gateway_gateway_response" "denied" {
  rest_api_id         = aws_api_gateway_rest_api.main.id
  response_type       = "UNAUTHORIZED"
  status_code         = "401"
  response_templates  = { "application/json" = "{\"message\":\"${var.words}\"}" }
  response_parameters = { "gatewayresponse.header.Authorization" = "'Basic'" }
}

resource "aws_api_gateway_documentation_part" "create" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  properties  = jsonencode({ description = var.words })

  location {
    type   = "METHOD"
    method = "POST"
    path   = "/orders"
  }
}

resource "aws_api_gateway_documentation_version" "one" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  version     = "one"
  description = var.words
  depends_on  = [aws_api_gateway_documentation_part.create]
}

resource "aws_api_gateway_client_certificate" "main" {
  description = var.words
}

resource "aws_api_gateway_deployment" "main" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  description = "one"
  triggers    = { words = var.words }

  depends_on = [
    aws_api_gateway_integration_response.create,
    aws_api_gateway_integration.all,
    aws_api_gateway_rest_api_policy.main,
  ]

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_api_gateway_stage" "live" {
  rest_api_id           = aws_api_gateway_rest_api.main.id
  deployment_id         = aws_api_gateway_deployment.main.id
  stage_name            = "live"
  description           = var.words
  documentation_version = aws_api_gateway_documentation_version.one.version
  client_certificate_id = aws_api_gateway_client_certificate.main.id
  cache_cluster_enabled = true
  cache_cluster_size    = var.words == "first" ? "0.5" : "1.6"
  xray_tracing_enabled  = var.words == "first"
  variables             = { (var.words) = "yes" }
  tags                  = { words = var.words }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.requests.arn
    format          = "$context.requestId ${var.words}"
  }

  canary_settings {
    deployment_id            = aws_api_gateway_deployment.main.id
    percent_traffic          = var.words == "first" ? 5.5 : 20
    stage_variable_overrides = { (var.words) = "canary" }
  }

  depends_on = [aws_api_gateway_account.main]
}

resource "aws_api_gateway_method_settings" "all" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  stage_name  = aws_api_gateway_stage.live.stage_name
  method_path = "*/*"

  settings {
    logging_level      = var.words == "first" ? "INFO" : "ERROR"
    data_trace_enabled = true
  }
}

resource "aws_api_gateway_method_settings" "create" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  stage_name  = aws_api_gateway_stage.live.stage_name
  method_path = "${trimprefix(aws_api_gateway_resource.orders.path, "/")}/POST"

  settings {
    caching_enabled                            = true
    cache_ttl_in_seconds                       = var.ttl
    cache_data_encrypted                       = true
    unauthorized_cache_control_header_strategy = "FAIL_WITH_403"
  }

  depends_on = [aws_api_gateway_method_settings.all]
}

resource "aws_api_gateway_api_key" "customer" {
  name        = "${var.name}-customer"
  description = var.words
  customer_id = var.words
  enabled     = var.words == "first"
  value       = "an-example-of-a-key-with-40-characters-1"
  tags        = { words = var.words }
}

resource "aws_api_gateway_usage_plan" "main" {
  name         = var.name
  description  = var.words
  product_code = var.words

  api_stages {
    api_id = aws_api_gateway_rest_api.main.id
    stage  = aws_api_gateway_stage.live.stage_name

    throttle {
      path        = "${aws_api_gateway_resource.orders.path}/POST"
      rate_limit  = var.ttl
      burst_limit = 3
    }
  }

  dynamic "quota_settings" {
    for_each = var.words == "first" ? [1] : []

    content {
      limit  = 20
      offset = 2
      period = "WEEK"
    }
  }
}

resource "aws_api_gateway_usage_plan_key" "main" {
  key_id        = aws_api_gateway_api_key.customer.id
  key_type      = "API_KEY"
  usage_plan_id = aws_api_gateway_usage_plan.main.id
}

# --- a link into a private network, and an API that only this network sees
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "main" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

resource "aws_lb" "main" {
  name               = var.name
  internal           = true
  load_balancer_type = "network"
  subnets            = [aws_subnet.main.id]
}

resource "aws_api_gateway_vpc_link" "main" {
  name        = var.name
  description = var.words
  target_arns = [aws_lb.main.arn]
  tags        = { words = var.words }
}

resource "aws_vpc_endpoint" "api" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.execute-api"
  vpc_endpoint_type = "Interface"
  subnet_ids        = [aws_subnet.main.id]
}

resource "aws_api_gateway_rest_api" "inside" {
  name = "${var.name}-inside"

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "execute-api:Invoke", Resource = "*" }]
  })

  endpoint_configuration {
    types            = ["PRIVATE"]
    vpc_endpoint_ids = [aws_vpc_endpoint.api.id]
  }
}

# --- an API from a document
resource "aws_api_gateway_rest_api" "document" {
  name = "${var.name}-document"

  body = jsonencode({
    openapi = "3.0.1"
    info    = { title = "document", version = "1.0", description = var.words }

    paths = {
      "/orders/{id}" = {
        get = {
          operationId = "read"
          parameters  = [{ name = "id", in = "path", required = true, schema = { type = "string" } }]
          security    = [{ key = [] }]

          responses = {
            "200" = { description = "ok", content = { "application/json" = { schema = { "$ref" = "#/components/schemas/Order" } } } }
          }

          x-amazon-apigateway-integration = {
            type             = "mock"
            requestTemplates = { "application/json" = "{\"statusCode\": 200}" }
            responses        = { default = { statusCode = "200", responseTemplates = { "application/json" = var.words } } }
          }
        }
      }
      "/{proxy+}" = {
        x-amazon-apigateway-any-method = {
          x-amazon-apigateway-integration = { type = "aws_proxy", httpMethod = "POST", uri = local.invoke }
        }
      }
    }

    components = {
      schemas         = { Order = { type = "object" } }
      securitySchemes = { key = { type = "apiKey", name = "x-api-key", in = "header" } }
    }
  })
}

resource "aws_api_gateway_deployment" "document" {
  rest_api_id = aws_api_gateway_rest_api.document.id
  triggers    = { body = sha1(aws_api_gateway_rest_api.document.body) }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_api_gateway_stage" "document" {
  rest_api_id   = aws_api_gateway_rest_api.document.id
  deployment_id = aws_api_gateway_deployment.document.id
  stage_name    = "live"
}

resource "aws_api_gateway_rest_api" "later" {
  name = "${var.name}-later"

  lifecycle {
    ignore_changes = [description, body]
  }
}

resource "aws_api_gateway_rest_api_put" "later" {
  rest_api_id      = aws_api_gateway_rest_api.later.id
  fail_on_warnings = true
  triggers         = { words = var.words }

  body = jsonencode({
    swagger = "2.0"
    info    = { title = "${var.name}-later", version = "1" }
    paths   = { "/" = { get = { responses = {}, x-amazon-apigateway-integration = { type = "mock" } } } }
  })
}

# --- names of its own
resource "aws_acm_certificate" "main" {
  domain_name       = "*.example.com"
  validation_method = "DNS"
}

resource "aws_api_gateway_domain_name" "regional" {
  domain_name              = "api.example.com"
  regional_certificate_arn = aws_acm_certificate.main.arn
  security_policy          = "TLS_1_2"
  tags                     = { words = var.words }

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_domain_name" "edge" {
  domain_name     = "edge.example.com"
  certificate_arn = aws_acm_certificate.main.arn
}

resource "aws_api_gateway_domain_name" "private" {
  domain_name     = "inside.example.com"
  certificate_arn = aws_acm_certificate.main.arn

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "execute-api:Invoke", Resource = "*" }]
  })

  endpoint_configuration {
    types = ["PRIVATE"]
  }
}

resource "aws_api_gateway_domain_name_access_association" "private" {
  access_association_source      = aws_vpc_endpoint.api.id
  access_association_source_type = "VPCE"
  domain_name_arn                = aws_api_gateway_domain_name.private.arn
}

resource "aws_api_gateway_base_path_mapping" "root" {
  api_id      = aws_api_gateway_rest_api.document.id
  stage_name  = aws_api_gateway_stage.document.stage_name
  domain_name = aws_api_gateway_domain_name.edge.domain_name
}

resource "aws_api_gateway_base_path_mapping" "orders" {
  api_id      = aws_api_gateway_rest_api.document.id
  stage_name  = aws_api_gateway_stage.document.stage_name
  domain_name = aws_api_gateway_domain_name.regional.domain_name
  base_path   = var.words
}

# --- what can be looked up
data "aws_api_gateway_api_key" "customer" {
  id = aws_api_gateway_api_key.customer.id
}

data "aws_api_gateway_api_keys" "all" {
  include_values = true
  depends_on     = [aws_api_gateway_api_key.customer]
}

data "aws_api_gateway_authorizer" "token" {
  rest_api_id   = aws_api_gateway_rest_api.main.id
  authorizer_id = aws_api_gateway_authorizer.token.id
}

data "aws_api_gateway_authorizers" "all" {
  rest_api_id = aws_api_gateway_rest_api.main.id
  depends_on  = [aws_api_gateway_authorizer.token, aws_api_gateway_authorizer.users]
}

data "aws_api_gateway_domain_name" "regional" {
  domain_name = aws_api_gateway_domain_name.regional.domain_name
}

data "aws_api_gateway_rest_api" "document" {
  name       = aws_api_gateway_rest_api.document.name
  depends_on = [aws_api_gateway_stage.document]
}

data "aws_api_gateway_resource" "order" {
  rest_api_id = aws_api_gateway_rest_api.document.id
  path        = "/orders/{id}"
  depends_on  = [aws_api_gateway_stage.document]
}

data "aws_api_gateway_export" "document" {
  rest_api_id = aws_api_gateway_stage.document.rest_api_id
  stage_name  = aws_api_gateway_stage.document.stage_name
  export_type = "oas30"
  parameters  = { extensions = "integrations" }
}

data "aws_api_gateway_sdk" "document" {
  rest_api_id = aws_api_gateway_stage.document.rest_api_id
  stage_name  = aws_api_gateway_stage.document.stage_name
  sdk_type    = "javascript"
}

data "aws_api_gateway_vpc_link" "main" {
  name = aws_api_gateway_vpc_link.main.name
}

output "found" {
  value = {
    key         = data.aws_api_gateway_api_key.customer.name
    keys        = length(data.aws_api_gateway_api_keys.all.items)
    authorizers = length(data.aws_api_gateway_authorizers.all.ids)
    order       = data.aws_api_gateway_resource.order.path_part
    paths       = sort(keys(jsondecode(data.aws_api_gateway_export.document.body).paths))
    link        = data.aws_api_gateway_vpc_link.main.status
    zone        = data.aws_api_gateway_domain_name.regional.regional_zone_id
    policy      = jsondecode(aws_api_gateway_rest_api_policy.main.policy).Statement[0].Condition.IpAddress["aws:SourceIp"]
  }
}
