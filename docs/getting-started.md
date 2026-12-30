# Getting started

## 1. Install

```bash
uv add --dev "mockkit-terraform @ git+https://github.com/phungmanhcuong/mockkit-terraform"
```

You also need Terraform 1.11 or later. If it is not in your `PATH`, set `MOCKKIT_TERRAFORM_BIN` to its path.

## 2. Lay out the tests

```text
modules/files/
├── main.tf                    # your module, not changed
└── tests/
    ├── files.tftest.hcl       # the provider block for the mock, and the steps
    └── store/main.tf          # a small helper module that uses what was made
```

## 3. Put the provider block into the test file

`uv run mockkit-terraform provider` prints it:

<!-- file: tests/module/provider.tf -->
```hcl
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  s3_use_path_style           = true
  skip_credentials_validation = true
  skip_metadata_api_check     = true
}
```

It stands in the test file only, so your module still works with the provider of whoever calls it.

> [!WARNING]
> Do not leave this block out. Without it, a test with a bucket did not end within 90 seconds.

## 4. Create it, then use it

The first `run` creates the module. The second one uses it through a helper module, and compares what comes back:

<!-- file: examples/files/tests/files.tftest.hcl -->
```hcl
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
```

The helper is Terraform too:

<!-- file: examples/files/tests/store/main.tf -->
```hcl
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
```

For what Terraform cannot do (send a message and read it from a queue, end a server), let the helper start a small Python
program. The [examples](https://github.com/phungmanhcuong/mockkit-terraform-example#how-an-example-is-built) show how.

## 5. Run it

```bash
terraform init
uv run mockkit-terraform test --fast
```

This example took about 6 seconds on a laptop. Leave `--fast` out when the test shall also delete everything, for example
to see whether a bucket with files can be deleted.

## 6. See it fail once

A test that never failed shows little. Break the module and run it again. What to break: [Which test, when](which-test.md#tests-that-would-not-notice).

## From pytest

The fixture `aws_mock` is an empty account for one test. The plugin registers itself:

<!-- function: tests/test_command.py::test_the_fixture_applies_a_module -->
```python
@needs_terraform
def test_the_fixture_applies_a_module(aws_mock, module):
    name = aws_mock.apply(module, name="shop")["parameter"]
    assert aws_mock.client("ssm").get_parameter(Name=name)["Parameter"]["Value"].endswith(":role/shop")
```

`apply` needs the provider block in the folder. Everything the fixture can do: [reference](reference.md#pytest).

## In CI

No AWS key is needed, only access to the Terraform registry. For GitHub Actions:

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: astral-sh/setup-uv@v6
  - uses: hashicorp/setup-terraform@v4
    with:
      terraform_wrapper: false
  - run: uv sync --locked
  - run: terraform init
  - run: uv run mockkit-terraform test --fast
```

The [workflow of the examples](https://github.com/phungmanhcuong/mockkit-terraform-example/blob/main/.github/workflows/tests.yml)
does the same for six modules, with each action fixed to a commit. Other CI systems were not tried.

## When something is wrong

| You see | Do |
|---|---|
| `Module not installed` | Run `terraform init`: it also installs the helper modules of the tests |
| `terraform was not found` | Install Terraform, or set `MOCKKIT_TERRAFORM_BIN` to its path |
| A `run` with a bucket never ends | Put the [provider block](#3-put-the-provider-block-into-the-test-file) into the test file |
| A role that does not exist is reported after two minutes | Wait: the AWS provider repeats this request, on real AWS too |
| `the rule for (...) failed` | A mistake in mockkit-terraform. Please open an issue with these lines. They go to the log of the mock: `aws_mock.log()` in pytest |
| An error that you do not expect | Look for the operation in [the services](services.md). If it is not there, the answer is moto's, and nobody compared it |
