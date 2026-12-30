# Reference

## Commands

| Command | What it does |
|---|---|
| `mockkit-terraform test [--fast] [--region R] [--runner-policy FILE] [options]` | Starts the mock, runs `terraform test` with your options in this folder, stops the mock |
| `mockkit-terraform run [--region R] [--runner-policy FILE] -- <command>` | Any command against an empty mock: `terraform apply`, `aws s3 ls`, a script |
| `mockkit-terraform serve [--region R] [--port P] [--runner-policy FILE]` | Keeps the mock running, and prints the settings that other programs need. Ends with Ctrl+C |
| `mockkit-terraform provider` | Prints the provider block for the test file |

| Option | Meaning |
|---|---|
| `--fast` | Ends when every `run` has passed. Terraform would then delete everything one by one; here the whole mock is thrown away. After a failure Terraform still ends by itself, because it prints the reason last |
| `--region` | The region in the environment, `us-east-1` if left out. The provider block of the test file has its own |
| `--port` | The port of `serve`, 5000 if left out. The other commands take a free one |
| `--runner-policy` | A file with a policy of the role that runs Terraform in CI. What it does not allow is refused, and a report is printed at the end. Can be given more than once. [Guide](pipeline-rights.md) |
| `--runner-boundary` | A permissions boundary or a rule of the organization, which must allow each action too. Can be given more than once |
| all others | Go to `terraform test`, such as `-filter=tests/files.tftest.hcl`, `-var name=shop`, `-verbose` |

The exit code is the one of Terraform or of your command, and 2 if the command line or a policy file is wrong.

## Environment

| Variable | Meaning |
|---|---|
| `MOCKKIT_TERRAFORM_BIN` | The Terraform program. If not set: `terraform`, then `tofu`. OpenTofu was not tested |

The programs that it starts get these, and no other variable that begins with `AWS_`:

| Variable | Value |
|---|---|
| `AWS_ENDPOINT_URL` | `http://localhost:<port>` |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | `fake` |
| `AWS_REGION`, `AWS_DEFAULT_REGION` | the region |
| `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE` | an empty file |
| `AWS_EC2_METADATA_DISABLED` | `true` |
| `AWS_PAGER` | empty |

The account has the number `111122223333`, the example number of the AWS documentation. It is empty at the start.

## pytest

| | |
|---|---|
| Fixture `aws_mock` | A running `AwsMock` for one test, thrown away after it. It takes some seconds to start |

## `AwsMock`

`from mockkit_terraform import AwsMock`. Use it with `with AwsMock() as aws:`, or through the fixture.

| | |
|---|---|
| `AwsMock(region="us-east-1", port=0, runner_policy=None, runner_boundary=None)` | Port 0 takes a free one. The policies are files or dictionaries, one or a list |
| `start()`, `stop()` | What `with` does for you |
| `apply(folder, **variables)` | `terraform init` and `apply`; returns the outputs. The folder needs the provider block. Raises `TerraformFailed` with the text of Terraform |
| `terraform(folder, *args)` | One Terraform command; returns the `subprocess.CompletedProcess` |
| `client(service, region=None)` | A boto3 client for the mock. It may do everything, also with a `runner_policy` |
| `rights()` | With a `runner_policy`: what was asked, as lists of result, operation, action and resource |
| `env` | The environment for your own programs, see [above](#environment) |
| `url` | The address of the mock |
| `log()` | What the mock wrote |

`mockkit_terraform.mock.PROVIDER` holds the text of the provider block.
