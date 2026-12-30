# mockkit-terraform

*An AWS on your computer for `terraform test`, checked against recorded answers of real AWS.*

[![tests](https://github.com/phungmanhcuong/mockkit-terraform/actions/workflows/tests.yml/badge.svg)](https://github.com/phungmanhcuong/mockkit-terraform/actions/workflows/tests.yml) ![Python 3.10 | 3.13 | 3.14](https://img.shields.io/badge/python-3.10%20%7C%203.13%20%7C%203.14-3776AB?logo=python&logoColor=white) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

`terraform test` with a `mock_provider` only checks your own values. Here Terraform and the real AWS provider **create, use and change** your resources, without an AWS account and without cost. What AWS refuses, the mock refuses too, with the same words.

```mermaid
flowchart LR
    t["terraform test"] --> p["the real<br/>AWS provider"] -->|"requests"| m["mockkit-terraform<br/>on your computer"]
    probe["your probes:<br/>send, read, count"] --> m
    m -.- g["an empty account,<br/>gone after the test"]
```

The mock is [moto](https://github.com/getmoto/moto) with rules where real AWS answers in another way. It belongs to the [mockkit](https://github.com/phungmanhcuong/mockkit) family: mockkit is for your Python code, this one for your Terraform code.

## Start

```bash
uv add --dev "mockkit-terraform @ git+https://github.com/phungmanhcuong/mockkit-terraform"
```

1. Put this provider block at the top of your test file (`uv run mockkit-terraform provider` prints it):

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

2. Run your tests:

   ```bash
   terraform init
   uv run mockkit-terraform test --fast
   ```

Examples to copy, each with a mistake that the test finds: [mockkit-terraform-example](https://github.com/phungmanhcuong/mockkit-terraform-example).

## Commands

| Command | What it does |
|---|---|
| `mockkit-terraform test [--fast] [options]` | starts the mock, runs `terraform test` with your options, stops the mock. `--fast` ends when every `run` has passed: nothing has to be deleted one by one |
| `mockkit-terraform run -- <command>` | any command against an empty mock: `terraform apply`, `aws s3 ls`, a script |
| `mockkit-terraform serve --port 5000` | keeps the mock running for several commands |
| `mockkit-terraform provider` | prints the provider block |

Your own AWS login and settings are taken away from these programs, so they cannot reach your real account. Another program than `terraform`: set `MOCKKIT_TERRAFORM_BIN`. `tofu` is taken if `terraform` is missing, but OpenTofu is not tested.

In pytest, the fixture `aws_mock` is an empty account for one test:

```python
def test_the_parameter_holds_the_role(aws_mock):
    out = aws_mock.apply("modules/app", name="shop")
    value = aws_mock.client("ssm").get_parameter(Name=out["parameter"])["Parameter"]["Value"]
    assert value.endswith(":role/shop")
```

## How close is it to real AWS?

159 test flows ran on real AWS on 30 December 2026. Their 20,903 requests are in this repository, and [the tests](tests/test_like_real_aws.py) send them to the mock and compare the answers value by value:

| Recordings | moto alone | First look | Now |
|---|---|---|---|
| Good modules (16) | 68.3% | - | 99.8% |
| Mistakes that AWS refused (7) | 74.5% | - | 100% |
| Held back A (31) | 77.2% | 98.8% | 99.6% |
| Held back B (40) | 56.7% | 98.5% | 99.6% |
| Held back C (65) | 63.1% | 98.2% | 99.7% |

*First look* is the fair number for a flow that the mock has not seen: the rules were committed before anybody looked at the recording. More: [the evidence](docs/evidence.md).

**This counts for the requests in the recordings: 263 operations of 22 services.** Other services work as moto does. See [what it cannot do](docs/limits.md) before you trust a green test.

## What it refuses, and moto accepts

| Mistake | Answer |
|---|---|
| a policy names a role that does not exist | `Invalid principal in policy` |
| the policy of a key does not allow S3 to use it | `not authorized to perform: kms:GenerateDataKey` |
| the load balancer is public, the network is not | `VPC ... has no internet gateway` |
| the container does not have the port of the load balancer | `did not have a container port 8080 defined` |
| an ARM server with an Intel image | `The architecture 'arm64' ... does not match the architecture 'x86_64'` |
| a bucket setting is sent to another region | `PermanentRedirect` |
| a table gets the name of one that was just deleted | `Table already exists` |

It also does what AWS does in silence: a queue drops messages that its policy does not allow, and a workflow fails if its role may not write to the table.

## More

[The evidence](docs/evidence.md) · [What it cannot do](docs/limits.md) · [Add a rule](docs/rules.md) · [Changes](CHANGELOG.md)

Not affiliated with Amazon Web Services or HashiCorp. See [NOTICE](NOTICE).
