# A Lambda function with a table and a log group. Its role is made by hand, before Terraform: this module creates no IAM.
terraform {
  required_providers {
    aws     = { source = "hashicorp/aws" }
    archive = { source = "hashicorp/archive" }
  }
}

variable "name" { type = string }
variable "role_arn" { type = string }

data "archive_file" "code" {
  type        = "zip"
  output_path = "${path.module}/code.zip"

  source {
    filename = "app.py"
    content  = "def handler(event, context):\n    return 1\n"
  }
}

resource "aws_dynamodb_table" "orders" {
  name         = var.name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  tags = { team = "shop" }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = 7
}

resource "aws_lambda_function" "app" {
  function_name    = var.name
  role             = var.role_arn
  runtime          = "python3.13"
  handler          = "app.handler"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256

  environment {
    variables = { TABLE = aws_dynamodb_table.orders.name }
  }

  depends_on = [aws_cloudwatch_log_group.app]
}

output "function" { value = aws_lambda_function.app.function_name }
