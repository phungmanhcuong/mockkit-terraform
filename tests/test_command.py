"""The command and the fixture, with real Terraform. Skipped where Terraform is missing."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from mockkit_terraform import cli, mock

try:
    mock.terraform_program()
    missing = False
except FileNotFoundError:
    missing = True
needs_terraform = pytest.mark.skipif(missing, reason="terraform is not installed")
MODULE = Path(__file__).parent / "module"


def command(*args, cwd=None):
    return subprocess.run(
        [sys.executable, "-m", "mockkit_terraform.cli", *args], cwd=cwd, capture_output=True, text=True
    )


@pytest.fixture
def module(tmp_path):
    shutil.copytree(MODULE, tmp_path / "m", ignore=shutil.ignore_patterns(".terraform*"))
    return tmp_path / "m"


def initialised(folder):
    done = subprocess.run(
        [mock.terraform_program(), "init", "-input=false"], cwd=folder, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr
    return folder


def test_each_mock_is_an_empty_account(aws_mock):
    assert aws_mock.client("s3").list_buckets()["Buckets"] == []
    assert aws_mock.client("sts").get_caller_identity()["Account"] == mock.ACCOUNT


def test_your_own_login_does_not_reach_the_programs(aws_mock, monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "production")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "real")
    env = aws_mock.env
    assert "AWS_PROFILE" not in env and "AWS_SESSION_TOKEN" not in env
    assert env["AWS_ENDPOINT_URL"].startswith("http://localhost:") and env["AWS_ACCESS_KEY_ID"] == "fake"


def test_the_mock_is_gone_afterwards():
    with mock.AwsMock() as aws:
        process = aws._process
    assert process.poll() is not None


def test_run_gives_the_exit_code_of_the_command():
    assert command("run", "--", sys.executable, "-c", "import sys; sys.exit(7)").returncode == 7
    assert command("run").returncode == 2
    assert command("dance").returncode == 2


def test_a_program_sees_only_the_mock():
    code = "import boto3; print(boto3.client('sts').get_caller_identity()['Account'], boto3.client('s3').meta.endpoint_url[:16])"
    assert command("run", "--region", "eu-west-1", "--", sys.executable, "-c", code).stdout.split() == [
        mock.ACCOUNT,
        "http://localhost",
    ]


def test_provider_block_is_printed():
    assert command("provider").stdout == mock.PROVIDER == (MODULE / "provider.tf").read_text()


def test_run_blocks_are_counted():
    assert cli.count_runs(MODULE, []) == 2
    assert cli.count_runs(MODULE, ["-filter=tests/role.tftest.hcl"]) == 2
    assert cli.count_runs(MODULE, ["-filter=tests/other.tftest.hcl"]) == 0


@needs_terraform
def test_terraform_test_passes_and_fails(module):
    initialised(module)
    good = command("test", "-no-color", cwd=module)
    assert good.returncode == 0 and "2 passed, 0 failed" in good.stdout, good.stdout + good.stderr
    quick = command("test", "--fast", "-no-color", cwd=module)
    assert quick.returncode == 0 and "2 passed. The mock is thrown away" in quick.stdout, quick.stdout + quick.stderr
    bad = command("test", "--fast", "-no-color", '-var=buckets=["files","files"]', cwd=module)
    assert bad.returncode == 1 and "BucketAlreadyOwnedByYou" in bad.stdout + bad.stderr


@needs_terraform
def test_the_fixture_applies_a_module(aws_mock, module):
    name = aws_mock.apply(module, name="shop")["parameter"]
    assert aws_mock.client("ssm").get_parameter(Name=name)["Parameter"]["Value"].endswith(":role/shop")


@needs_terraform
def test_what_aws_refuses_is_refused(aws_mock, module):
    with pytest.raises(mock.TerraformFailed, match="BucketAlreadyOwnedByYou"):
        aws_mock.apply(module, name="shop", buckets=["files", "files"])


def test_two_requests_at_the_same_moment(aws_mock):
    """Terraform sends many requests at once. Only one of them may get the name."""
    from concurrent.futures import ThreadPoolExecutor

    from botocore.exceptions import ClientError

    def make(_):
        try:
            aws_mock.client("s3", "eu-west-1").create_bucket(
                Bucket="only-one", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"}
            )
            return "made"
        except ClientError as e:
            return e.response["Error"]["Code"]

    with ThreadPoolExecutor(8) as pool:
        got = sorted(pool.map(make, range(8)))
    assert got == ["BucketAlreadyOwnedByYou"] * 7 + ["made"]


def test_an_execution_without_a_name_gets_one(aws_mock):
    import json

    trust = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "states.amazonaws.com"}}
    role = aws_mock.client("iam").create_role(
        RoleName="w", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust]})
    )["Role"]["Arn"]
    sfn = aws_mock.client("stepfunctions")
    definition = json.dumps({"StartAt": "A", "States": {"A": {"Type": "Succeed"}}})
    machine = sfn.create_state_machine(name="m", definition=definition, roleArn=role)["stateMachineArn"]
    names = {sfn.start_execution(stateMachineArn=machine)["executionArn"].split(":")[-1] for _ in range(3)}
    assert len(names) == 3 and "None" not in names
