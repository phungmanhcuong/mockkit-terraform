<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img alt="mockkit-terraform" src="docs/assets/logo-light.svg" width="400">
  </picture>
</p>

<p align="center"><em>An AWS on your computer for <code>terraform test</code>, checked against recorded answers of real AWS.</em></p>

<p align="center">
  <a href="https://github.com/phungmanhcuong/mockkit-terraform/actions/workflows/tests.yml"><img src="https://github.com/phungmanhcuong/mockkit-terraform/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.10%20%7C%203.13%20%7C%203.14-3776AB?logo=python&logoColor=white" alt="Python 3.10 | 3.13 | 3.14">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://github.com/astral-sh/ruff"><img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Ruff"></a>
</p>

---

mockkit-terraform starts an empty AWS account on your computer and runs `terraform test` against it. Terraform and the real
AWS provider create, use and change your resources, with no AWS account and no cost. What AWS refuses, the mock refuses
too, with the same words.

It is [moto](https://github.com/getmoto/moto) with rules where real AWS answers in another way, and it belongs to the
[mockkit](https://github.com/phungmanhcuong/mockkit) family: mockkit is for your Python code, this one for your Terraform code.

## Highlights

| | |
|---|---|
| 🏗️ **Your module as it is** | One provider block in the test file; nothing changes in the module ([getting started](docs/getting-started.md)) |
| 🎯 **Checked against real AWS** | 196 recorded flows with 27,448 requests; at least 99.5% of the compared values are the same ([evidence](docs/evidence.md)) |
| 🚫 **Refuses what AWS refuses** | Unknown roles, keys that S3 may not use, a wrong container port, and [more](docs/services.md#what-real-aws-refused) |
| 📬 **Resources that work** | Send a message, store a file, start a workflow, end a server, and look at what happened |
| 🌐 **Networks and APIs** | More than 300 Terraform resources: Network Firewall, transit gateways, VPN, Direct Connect, Route 53, WAF, API Gateway, Cognito, GuardDuty ([which, and how sure](docs/networks.md)) |
| 🔑 **Rights of your pipeline** | Give it the policy of your CI role, and a missing permission fails the test ([guide](docs/pipeline-rights.md)) |
| 🤫 **Silent mistakes too** | A queue drops messages that its policy does not allow, as on AWS, and no error tells you |
| ⚡ **Fast end** | `--fast` stops when every `run` has passed: nothing is deleted one by one |
| 🔒 **Away from your account** | Your AWS login and settings are taken out of the programs it starts ([how](docs/how-it-works.md#your-own-login)) |
| 🐍 **pytest fixture** | `aws_mock` is an empty account for one test ([reference](docs/reference.md#pytest)) |
| 🧭 **Clear limits** | What was compared, and [what it cannot do](docs/limits.md) |

## Installation

```bash
uv add --dev "mockkit-terraform @ git+https://github.com/phungmanhcuong/mockkit-terraform"
```

Needs Python 3.10 or later, Terraform 1.11 or later, and Linux or macOS.

## A 30-second example

A module makes a bucket whose files are encrypted with an own key ([`main.tf`](examples/files/main.tf)). The test creates it,
and then stores a file, as a user of the module would:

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

```bash
terraform init
uv run mockkit-terraform test --fast
```

```text
tests/files.tftest.hcl... in progress
  run "created"... pass
  run "a_file_can_be_stored"... pass

2 passed. The mock is thrown away, so nothing has to be deleted.
```

Now a mistake: the policy of the key asks for the name of the app, but S3 sends the name of the bucket.

```diff
-        Condition = { StringLike = { "kms:ViaService" = "s3.*.amazonaws.com" } }
+        Condition = { StringEquals = { "kms:EncryptionContext:app" = var.name } }
```

`terraform validate` is happy, and the bucket is created. But nobody can store a file, and the test says why, as AWS does:
`api error AccessDenied: User: arn:aws:iam::111122223333:user/terraform is not authorized to perform: kms:GenerateDataKey`.

> [!TIP]
> [mockkit-terraform-example](https://github.com/phungmanhcuong/mockkit-terraform-example) has six modules to copy: messages,
> a bucket, an upgrade that keeps the data, servers, a workflow, and pytest. Each has mistakes that its test finds.

## How it works

```mermaid
flowchart LR
    T["terraform test"] --> P["the real<br/>AWS provider"] -->|"requests"| K{{"mockkit-terraform<br/>127.0.0.1"}}
    U["your probes:<br/>send, read, count"] --> K
    K --> R["rules: refuse,<br/>correct, answer"]
    R <--> M["moto:<br/>keeps the state"]
    K -.->|"at the end"| G(["everything<br/>is gone"])
```

A rule looks at a request before moto gets it, or corrects the answer after it. Details: [how it works](docs/how-it-works.md).

## How close is it to real AWS?

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scores-dark.svg">
    <img alt="Bar chart: values that are the same as on real AWS, for moto alone and for mockkit-terraform, on four sets of flows that the mock had never seen" src="docs/assets/scores-light.svg">
  </picture>
</p>

<p align="center"><em>First look: the rules were committed before anybody looked at these recordings, and scored once.
Since then their differences became rules too. D are network modules whose rules came from the documentation alone.
All numbers and the method: <a href="docs/evidence.md">evidence</a>.</em></p>

> [!IMPORTANT]
> This counts for the [operations in the recordings](docs/services.md): 713 of 35 services. The rest comes [from AWS's documentation or from moto](docs/limits.md#services).

## What it refuses, and moto accepts

| Mistake | Answer |
|---|---|
| The trust policy of a role names a role that does not exist | `Invalid principal in policy` |
| The policy of a key does not allow S3 to use it ¹ | `not authorized to perform: kms:GenerateDataKey` |
| A public load balancer in a network without an internet gateway ¹ | `VPC ... has no internet gateway` |
| The container does not have the port of the load balancer | `did not have a container port 8080 defined` |
| An Auto Scaling group with ARM servers and an Intel image | `The architecture 'arm64' ... does not match the architecture 'x86_64'` |
| A bucket setting is sent to another region | `PermanentRedirect` |
| A table gets the name of one that was just deleted | `Table already exists` |

¹ Seen on real AWS while the recordings were made, but not kept in one. The others are in the recordings.

## Documentation

| Guide | What is in it |
|---|---|
| [Getting started](docs/getting-started.md) | Install, the provider block, first test, using what was made, CI, and what to do when something is wrong |
| [Which test, when](docs/which-test.md) | `validate`, `mock_provider`, this mock or real AWS; tests that would not notice a mistake; rules for coding agents |
| [May my pipeline do this?](docs/pipeline-rights.md) | Find a missing permission of the CI role before AWS does, and what this cannot find |
| [Networks, APIs and sign-in](docs/networks.md) | Network Firewall, VPC, transit gateway, VPN, Route 53, WAF, API Gateway, Cognito, GuardDuty: which resources work, and how sure we are |
| [Which AWS services were compared](docs/services.md) | Every operation in the recordings, with its score, and everything that AWS refused |
| [What it cannot do](docs/limits.md) | Read this before you trust a green test |
| [Evidence](docs/evidence.md) | What was recorded on real AWS, how it is compared, and how to check it yourself |
| [Reference](docs/reference.md) | Commands, options, environment variables, the fixture and the Python class |
| [How it works](docs/how-it-works.md) | The way of a request, your own login, the fast end |
| [Add a rule](docs/rules.md) | Three kinds of rules, and what a new one needs |
| [Examples](https://github.com/phungmanhcuong/mockkit-terraform-example) | Six modules to copy, each with mistakes that the test finds |

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the setup, the tests and how the generated
pages are rebuilt. Security: [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[Apache-2.0](LICENSE). Not affiliated with Amazon Web Services or HashiCorp; see [NOTICE](NOTICE).
