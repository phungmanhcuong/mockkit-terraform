# HTTP and WebSocket APIs (API Gateway v2), all the parts that network-services/http-api does not have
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

variable "limit" {
  type    = number
  default = 10
}

data "aws_region" "current" {}
data "aws_caller_identity" "me" {}

locals {
  function = "arn:aws:lambda:${data.aws_region.current.region}:${data.aws_caller_identity.me.account_id}:function:${var.name}"
  invoke   = "arn:aws:apigateway:${data.aws_region.current.region}:lambda:path/2015-03-31/functions/${local.function}/invocations"
}

# --- an HTTP API
resource "aws_apigatewayv2_api" "main" {
  name                         = "${var.name}-${var.words}"
  protocol_type                = "HTTP"
  description                  = var.words
  version                      = var.words
  disable_execute_api_endpoint = var.words != "first"
  ip_address_type              = var.words == "first" ? "ipv4" : "dualstack"
  tags                         = { words = var.words }

  dynamic "cors_configuration" {
    for_each = var.words == "first" ? [1] : []

    content {
      allow_origins     = ["https://shop.example.com"]
      allow_headers     = ["x-words"]
      expose_headers    = ["x-words"]
      allow_credentials = true
    }
  }
}

resource "aws_apigatewayv2_authorizer" "function" {
  api_id                            = aws_apigatewayv2_api.main.id
  name                              = var.words
  authorizer_type                   = "REQUEST"
  authorizer_uri                    = local.invoke
  authorizer_payload_format_version = "2.0"
  authorizer_result_ttl_in_seconds  = var.limit
  enable_simple_responses           = var.words == "first"
  identity_sources                  = ["$request.header.Authorization"]
}

resource "aws_apigatewayv2_integration" "queue" {
  api_id              = aws_apigatewayv2_api.main.id
  integration_type    = "AWS_PROXY"
  integration_subtype = "SQS-SendMessage"
  credentials_arn     = aws_iam_role.app.arn
  description         = var.words

  request_parameters = merge(
    { QueueUrl = "https://sqs.us-east-1.amazonaws.com/111122223333/orders", MessageBody = "$request.body.${var.words}" },
    var.words == "first" ? { MessageGroupId = "one" } : {},
  )
}

resource "aws_apigatewayv2_integration" "inside" {
  api_id                 = aws_apigatewayv2_api.main.id
  integration_type       = "HTTP_PROXY"
  integration_method     = "ANY"
  integration_uri        = aws_service_discovery_service.main.arn
  connection_type        = "VPC_LINK"
  connection_id          = aws_apigatewayv2_vpc_link.main.id
  timeout_milliseconds   = var.words == "first" ? 5000 : 6000
  payload_format_version = "1.0"

  tls_config {
    server_name_to_verify = "${var.words}.example.com"
  }

  response_parameters {
    status_code = 403
    mappings    = { "append:header.words" = "one" }
  }

  response_parameters {
    status_code = var.words == "first" ? 500 : 404
    mappings    = { "overwrite:statuscode" = "503" }
  }
}

resource "aws_apigatewayv2_route" "create" {
  api_id             = aws_apigatewayv2_api.main.id
  route_key          = "POST /${var.words}"
  target             = "integrations/${aws_apigatewayv2_integration.queue.id}"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.function.id
  operation_name     = var.words
}

resource "aws_apigatewayv2_route" "rest" {
  api_id             = aws_apigatewayv2_api.main.id
  route_key          = "$default"
  target             = "integrations/${aws_apigatewayv2_integration.inside.id}"
  authorization_type = var.words == "first" ? "AWS_IAM" : "NONE"
}

resource "aws_apigatewayv2_deployment" "main" {
  api_id      = aws_apigatewayv2_api.main.id
  description = "one"
  triggers    = { words = var.words }
  depends_on  = [aws_apigatewayv2_route.create, aws_apigatewayv2_route.rest]

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_apigatewayv2_stage" "live" {
  api_id          = aws_apigatewayv2_api.main.id
  name            = "live"
  description     = var.words
  deployment_id   = aws_apigatewayv2_deployment.main.id
  stage_variables = { (var.words) = "yes" }
  tags            = { words = var.words }

  route_settings {
    route_key                = aws_apigatewayv2_route.create.route_key
    detailed_metrics_enabled = true
    throttling_burst_limit   = 5
    throttling_rate_limit    = var.limit
  }

  dynamic "access_log_settings" {
    for_each = var.words == "first" ? [1] : []

    content {
      destination_arn = aws_cloudwatch_log_group.requests.arn
      format          = "$context.requestId"
    }
  }
}

resource "aws_cloudwatch_log_group" "requests" {
  name              = "/api/${var.name}"
  retention_in_days = 1
}

# --- in one step, and from a document
resource "aws_iam_role" "app" {
  name = "${var.name}-api"

  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "apigateway.amazonaws.com" } }]
  })
}

resource "aws_apigatewayv2_api" "quick" {
  name            = "${var.name}-quick"
  protocol_type   = "HTTP"
  route_key       = "GET /quick"
  target          = var.words == "first" ? "https://www.example.com" : "https://www.example.org"
  credentials_arn = null
}

resource "aws_apigatewayv2_api" "document" {
  name          = "${var.name}-document"
  protocol_type = "HTTP"
  version       = "1.0"

  body = jsonencode({
    openapi = "3.0.1"
    info    = { title = "${var.name}-document", version = "1.0" }

    paths = {
      "/orders/{id}" = {
        get = {
          operationId = "read"
          security    = [{ users = ["orders"] }]

          x-amazon-apigateway-integration = {
            type                 = "http_proxy"
            httpMethod           = "GET"
            uri                  = "https://${var.words}.example.com"
            payloadFormatVersion = "1.0"
          }
        }
      }
    }

    components = {
      securitySchemes = {
        users = {
          type = "oauth2"

          x-amazon-apigateway-authorizer = {
            type             = "jwt"
            identitySource   = "$request.header.Authorization"
            jwtConfiguration = { issuer = "https://accounts.google.com", audience = ["shop"] }
          }
        }
      }
    }
  })
}

resource "aws_apigatewayv2_stage" "document" {
  api_id      = aws_apigatewayv2_api.document.id
  name        = "$default"
  auto_deploy = true
}

# --- a WebSocket API
resource "aws_apigatewayv2_api" "chat" {
  name                       = "${var.name}-chat"
  protocol_type              = "WEBSOCKET"
  route_selection_expression = "$request.body.action"
}

resource "aws_apigatewayv2_model" "message" {
  api_id       = aws_apigatewayv2_api.chat.id
  name         = "Message"
  content_type = "application/json"
  description  = var.words
  schema       = jsonencode({ type = "object", title = var.words })
}

resource "aws_apigatewayv2_integration" "chat" {
  api_id                        = aws_apigatewayv2_api.chat.id
  integration_type              = "MOCK"
  passthrough_behavior          = "WHEN_NO_TEMPLATES"
  template_selection_expression = "\\$default"
  request_templates             = { "\\$default" = "{\"statusCode\": 200, \"words\": \"${var.words}\"}" }
}

resource "aws_apigatewayv2_integration_response" "chat" {
  api_id                        = aws_apigatewayv2_api.chat.id
  integration_id                = aws_apigatewayv2_integration.chat.id
  integration_response_key      = "/200/"
  template_selection_expression = var.words
  response_templates            = { "\\$default" = jsonencode({ words = var.words }) }
}

resource "aws_apigatewayv2_route" "say" {
  api_id                              = aws_apigatewayv2_api.chat.id
  route_key                           = "say"
  target                              = "integrations/${aws_apigatewayv2_integration.chat.id}"
  api_key_required                    = var.words == "first"
  model_selection_expression          = "action"
  request_models                      = { action = aws_apigatewayv2_model.message.name }
  route_response_selection_expression = "$default"

  dynamic "request_parameter" {
    for_each = var.words == "first" ? ["one", "two"] : ["two"]

    content {
      request_parameter_key = "route.request.querystring.${request_parameter.value}"
      required              = var.words == "first"
    }
  }
}

resource "aws_apigatewayv2_route_response" "say" {
  api_id                     = aws_apigatewayv2_api.chat.id
  route_id                   = aws_apigatewayv2_route.say.id
  route_response_key         = "$default"
  model_selection_expression = var.words
  response_models            = { (var.words) = aws_apigatewayv2_model.message.name }
}

resource "aws_apigatewayv2_deployment" "chat" {
  api_id     = aws_apigatewayv2_api.chat.id
  depends_on = [aws_apigatewayv2_route.say]
}

resource "aws_api_gateway_account" "main" {
  cloudwatch_role_arn = aws_iam_role.app.arn
}

resource "aws_apigatewayv2_stage" "chat" {
  api_id        = aws_apigatewayv2_api.chat.id
  name          = "live"
  deployment_id = aws_apigatewayv2_deployment.chat.id

  default_route_settings {
    logging_level          = var.words == "first" ? "INFO" : "ERROR"
    data_trace_enabled     = true
    throttling_rate_limit  = var.limit
    throttling_burst_limit = 5
  }

  depends_on = [aws_api_gateway_account.main]
}

# --- a link into a private network
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "main" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

resource "aws_security_group" "main" {
  name   = var.name
  vpc_id = aws_vpc.main.id
}

resource "aws_service_discovery_http_namespace" "main" {
  name = var.name
}

resource "aws_service_discovery_service" "main" {
  name         = var.name
  namespace_id = aws_service_discovery_http_namespace.main.id
}

resource "aws_apigatewayv2_vpc_link" "main" {
  name               = "${var.name}-${var.words}"
  security_group_ids = [aws_security_group.main.id]
  subnet_ids         = [aws_subnet.main.id]
  tags               = { words = var.words }
}

# --- a name of its own, with a mapping and with rules
resource "aws_acm_certificate" "main" {
  count             = 2
  domain_name       = "*.example.com"
  validation_method = "DNS"
}

resource "aws_apigatewayv2_domain_name" "main" {
  domain_name  = "api.example.com"
  routing_mode = "ROUTING_RULE_THEN_API_MAPPING"
  tags         = { words = var.words }

  domain_name_configuration {
    certificate_arn = aws_acm_certificate.main[var.words == "first" ? 0 : 1].arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }

  dynamic "mutual_tls_authentication" {
    for_each = var.words == "first" ? [1] : []

    content {
      truststore_uri = "s3://${var.name}-trust/ca.pem"
    }
  }
}

resource "aws_apigatewayv2_api_mapping" "main" {
  api_id          = aws_apigatewayv2_api.main.id
  domain_name     = aws_apigatewayv2_domain_name.main.id
  stage           = aws_apigatewayv2_stage.live.id
  api_mapping_key = "${var.words}/v1"
}

resource "aws_apigatewayv2_routing_rule" "main" {
  domain_name = aws_apigatewayv2_domain_name.main.domain_name
  priority    = var.limit

  action {
    invoke_api {
      api_id          = aws_apigatewayv2_api.main.id
      stage           = aws_apigatewayv2_stage.live.id
      strip_base_path = var.words == "first"
    }
  }

  condition {
    match_base_paths {
      any_of = [var.words]
    }
  }

  condition {
    match_headers {
      any_of {
        header     = "x-words"
        value_glob = "${var.words}*"
      }
    }
  }
}

# --- what can be looked up
data "aws_apigatewayv2_api" "main" {
  api_id = aws_apigatewayv2_api.main.id
}

data "aws_apigatewayv2_apis" "sockets" {
  protocol_type = "WEBSOCKET"
  depends_on    = [aws_apigatewayv2_api.chat]
}

data "aws_apigatewayv2_export" "document" {
  api_id        = aws_apigatewayv2_api.document.id
  specification = "OAS30"
  output_type   = "JSON"
}

data "aws_apigatewayv2_vpc_link" "main" {
  vpc_link_id = aws_apigatewayv2_vpc_link.main.id
}

output "found" {
  value = {
    name    = data.aws_apigatewayv2_api.main.name
    sockets = length(data.aws_apigatewayv2_apis.sockets.ids)
    paths   = join(" ", keys(jsondecode(data.aws_apigatewayv2_export.document.body).paths))
    link    = data.aws_apigatewayv2_vpc_link.main.name
    chat    = aws_apigatewayv2_stage.chat.invoke_url
  }
}
