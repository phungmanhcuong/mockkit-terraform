# Stores a file in the bucket and reads it again
variable "bucket" { type = string }

resource "aws_s3_object" "hello" {
  bucket       = var.bucket
  key          = "hello.txt"
  content      = "hello"
  content_type = "text/plain"
}

data "aws_s3_object" "hello" {
  bucket = aws_s3_object.hello.bucket
  key    = aws_s3_object.hello.key
}

output "text" { value = data.aws_s3_object.hello.body }
