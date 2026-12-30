"""May the pipeline do this? The decisions are compared with real AWS, the rest with requests to the mock."""

import csv
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import boto3
import pytest
import score
from botocore.config import Config
from botocore.exceptions import ClientError

from mockkit_terraform import cli, mock, rights

HERE = Path(__file__).parent
EXAMPLE = HERE.parent / "examples/pipeline"
ANSWERS = json.loads((HERE / "rights/answers.json").read_text())
A = mock.ACCOUNT
ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}

try:
    mock.terraform_program()
    missing = False
except FileNotFoundError:
    missing = True
needs_terraform = pytest.mark.skipif(missing, reason="terraform is not installed")


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action, resource="*", **more):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **more}


def pipeline(aws, service):
    """A client with the rights of the pipeline. aws.client() may do everything."""
    return boto3.client(
        service,
        endpoint_url=aws.url,
        region_name="us-east-1",
        aws_access_key_id="fake",
        aws_secret_access_key="fake",
        config=Config(retries={"total_max_attempts": 1}),
    )


def refused(call, **parameters):
    with pytest.raises(ClientError) as e:
        call(**parameters)
    return e.value.response["Error"]["Code"], e.value.response["Error"]["Message"]


# --- decisions, compared with real AWS --------------------------------------------------------------------------------


@pytest.mark.parametrize("a", ANSWERS, ids=lambda a: a["name"])
def test_the_decision_is_that_of_real_aws(a):
    facts = {"aws:tagkeys": None, "iam:permissionsboundary": None, **a["context"]}  # None: surely not there
    result, by_deny = rights.answer([policy(*a["policy"])], a["action"], a["resource"], facts)
    if a["boundary"] and result:
        more, by_deny = rights.answer([policy(*a["boundary"])], a["action"], a["resource"], facts)
        result = min(result, more)
    here = {rights.YES: "allowed", rights.MAYBE: "not sure", rights.NO: "explicitDeny" if by_deny else "implicitDeny"}
    assert here[result] == a["aws"]


def test_what_is_not_known_is_not_sure():
    owner = {"Condition": {"StringEquals": {"aws:ResourceTag/team": "shop"}}}
    ask = lambda *s, resource="arn:x": rights.answer([policy(*s)], "ec2:DeleteVpc", resource, {})[0]
    assert ask(allow("*", **owner)) == rights.MAYBE
    assert ask(ALL, {**ALL, "Effect": "Deny", **owner}) == rights.MAYBE
    assert ask(allow("s3:*", **owner)) == rights.NO
    assert ask(allow("*", "arn:x"), resource=None) == rights.MAYBE
    assert ask(ALL, resource=None) == rights.YES
    assert ask(allow("*", "arn:${aws:PrincipalTag/team}")) == rights.MAYBE


# --- which permissions a request needs ---------------------------------------------------------------------------------


def test_every_compared_operation_has_its_permission():
    with (HERE.parent / "docs/data/operations.csv").open() as f:
        for r in csv.DictReader(f):
            first, others = rights.table()[r["service"]]["operations"][r["operation"]]
            assert first or r["service"].startswith("apigateway") and others, (
                r
            )  # there it is the method: apigateway:POST


def test_requests_and_what_they_need():
    """Beside the action of the same name: roles that are handed over, tags, and more than one resource."""
    trust = json.dumps(
        policy({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}})
    )
    arn = lambda service, rest: f"arn:aws:{service}:us-east-1:{A}:{rest}"
    role = f"arn:aws:iam::{A}:role/team/server"
    with mock.AwsMock(runner_policy=policy(ALL)) as aws:

        def asked(call, **parameters):
            before = len(aws.rights())
            got = call(**parameters)
            return got, {(action, resource) for _, _, action, resource in aws.rights()[before:]}

        iam, ec2, kms, events, s3 = (pipeline(aws, s) for s in ("iam", "ec2", "kms", "events", "s3"))
        _, need = asked(iam.create_role, RoleName="server", Path="/team/", AssumeRolePolicyDocument=trust)
        assert need == {("iam:CreateRole", role)}
        assert asked(iam.get_role, RoleName="server")[1] == {("iam:GetRole", role)}
        profile = f"arn:aws:iam::{A}:instance-profile/server"
        iam.create_instance_profile(InstanceProfileName="server")
        _, need = asked(iam.add_role_to_instance_profile, InstanceProfileName="server", RoleName="server")
        assert need == {("iam:AddRoleToInstanceProfile", profile), ("iam:PassRole", role)}
        data = {"IamInstanceProfile": {"Name": "server"}, "ImageId": "ami-12345678901234567"}
        _, need = asked(ec2.create_launch_template, LaunchTemplateName="t", LaunchTemplateData=data)
        assert need == {("ec2:CreateLaunchTemplate", arn("ec2", "launch-template/*")), ("iam:PassRole", role)}

        spec = [{"ResourceType": "vpc", "Tags": [{"Key": "team", "Value": "shop"}]}]
        got, need = asked(ec2.create_vpc, CidrBlock="10.0.0.0/16", TagSpecifications=spec)
        assert need == {("ec2:CreateVpc", arn("ec2", "vpc/*")), ("ec2:CreateTags", arn("ec2", "vpc/*"))}
        vpc = got["Vpc"]["VpcId"]
        got, need = asked(ec2.create_subnet, CidrBlock="10.0.1.0/24", VpcId=vpc)
        assert need == {("ec2:CreateSubnet", arn("ec2", x)) for x in ("subnet/*", f"vpc/{vpc}")}
        table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
        link = ec2.associate_route_table(RouteTableId=table, SubnetId=got["Subnet"]["SubnetId"])["AssociationId"]
        _, need = asked(ec2.disassociate_route_table, AssociationId=link)
        assert need == {("ec2:DisassociateRouteTable", arn("ec2", f"route-table/{table}"))}
        assert asked(ec2.describe_vpcs)[1] == {("ec2:DescribeVpcs", "*")}

        got, need = asked(kms.create_key, Tags=[{"TagKey": "team", "TagValue": "shop"}])
        assert need == {("kms:CreateKey", "*"), ("kms:TagResource", arn("kms", "key/*"))}
        key = got["KeyMetadata"]["Arn"]
        _, need = asked(kms.create_alias, AliasName="alias/shop", TargetKeyId=key)
        assert need == {("kms:CreateAlias", key), ("kms:CreateAlias", arn("kms", "alias/shop"))}
        secret, need = asked(kms.encrypt, KeyId="alias/shop", Plaintext=b"x")
        assert need == {("kms:Encrypt", key)}
        assert asked(kms.decrypt, CiphertextBlob=secret["CiphertextBlob"])[1] == {("kms:Decrypt", key)}

        bus = events.create_event_bus(Name="shop")["EventBusArn"]
        _, need = asked(events.create_archive, ArchiveName="all", EventSourceArn=bus)
        assert need == {("events:CreateArchive", bus), ("events:CreateArchive", arn("events", "archive/all"))}
        assert asked(events.put_rule, Name="r", EventBusName="shop", EventPattern='{"source":["a"]}')[1] == {
            ("events:PutRule", arn("events", "rule/shop/r"))
        }

        assert asked(s3.create_bucket, Bucket="files")[1] == {("s3:CreateBucket", "arn:aws:s3:::files")}
        assert asked(s3.head_bucket, Bucket="files")[1] == {("s3:ListBucket", "arn:aws:s3:::files")}
        _, need = asked(s3.put_object, Bucket="files", Key="in/a b.csv", Body=b"x", Tagging="team=shop")
        assert need == {(f"s3:{x}", "arn:aws:s3:::files/in/a b.csv") for x in ("PutObject", "PutObjectTagging")}
        assert "the rights for" not in aws.log()


FLOWS = {
    re.sub(r"-\d+\.jsonl\.gz$", "", p.name): p
    for s in ("seen", "held-back-a", "held-back-b")
    for p in score.recordings(s)
}


@pytest.fixture(scope="module")
def replayed(tmp_path_factory):
    """One recording of real AWS of each kind, by a pipeline that may do everything."""
    folder = tmp_path_factory.mktemp("rights")

    def one(name):
        settings = {"policies": [policy(ALL)], "boundaries": [], "report": str(folder / name)}
        plain = [r[4] for r in score.run("like-aws", FLOWS[name])[1]]
        checked = [r[4] for r in score.run("like-aws", FLOWS[name], {rights.SETTINGS: json.dumps(settings)})[1]]
        return plain, checked, [json.loads(line) for line in (folder / name).read_text().splitlines()]

    with ThreadPoolExecutor(min(8, os.cpu_count() or 1)) as pool:
        return dict(zip(FLOWS, pool.map(one, FLOWS), strict=True))


def test_a_pipeline_that_may_do_everything_sees_the_same_aws(replayed):
    percent = lambda rows: 100 * sum(r in score.GOOD for r in rows) / len(rows)
    for name, (plain, checked, records) in replayed.items():
        assert abs(percent(plain) - percent(checked)) < 1, name  # some answers depend on the moment
        assert records and {r[0] for r in records} == {"allowed"}, name


def test_the_resource_is_known_for_nearly_every_request(replayed):
    records = [r for _, _, found in replayed.values() for r in found]
    unknown = {r[1] for r in records if r[3] is None}
    assert unknown <= {
        "autoscaling:TerminateInstanceInAutoScalingGroup",
        "cloudwatch:DescribeAlarms",
        "ec2:GetInstanceUefiData",  # the recorded request has the ID of an image, and AWS refuses it
        "s3:DeleteObjects",
    }


# --- what the pipeline sees --------------------------------------------------------------------------------------------


def test_each_service_refuses_in_its_own_words():
    with mock.AwsMock(runner_policy=policy(allow("s3:ListAllMyBuckets"))) as aws:
        code, words = refused(pipeline(aws, "dynamodb").delete_table, TableName="shop")
        assert code == "AccessDeniedException"
        assert words == (
            f"User: arn:aws:iam::{A}:user/terraform is not authorized to perform: dynamodb:DeleteTable on resource: "
            f"arn:aws:dynamodb:us-east-1:{A}:table/shop because no identity-based policy allows the dynamodb:DeleteTable action"
        )
        code, words = refused(pipeline(aws, "ec2").create_vpc, CidrBlock="10.0.0.0/16")
        assert code == "UnauthorizedOperation" and words.startswith("You are not authorized to perform this operation.")
        assert refused(pipeline(aws, "s3").create_bucket, Bucket="files")[0] == "AccessDenied"
        assert refused(pipeline(aws, "iam").list_roles)[0] == "AccessDenied"
        assert refused(pipeline(aws, "sns").create_topic, Name="t")[0] == "AuthorizationError"
        assert refused(pipeline(aws, "lambda").delete_function, FunctionName="f")[0] == "AccessDeniedException"
        assert pipeline(aws, "s3").list_buckets()["Buckets"] == []
        assert pipeline(aws, "sts").get_caller_identity()["Account"] == A  # needs no permission on AWS either


def test_deny_and_boundary_say_so():
    deny = {"Effect": "Deny", "Action": "sqs:*", "Resource": "*"}
    with mock.AwsMock(runner_policy=policy(ALL, deny), runner_boundary=policy(allow(["s3:*", "sqs:*"]))) as aws:
        words = refused(pipeline(aws, "sqs").create_queue, QueueName="q")[1]
        assert words.endswith("with an explicit deny in an identity-based policy")
        words = refused(pipeline(aws, "sns").create_topic, Name="t")[1]
        assert words.endswith("because no permissions boundary allows the sns:CreateTopic action")
        pipeline(aws, "s3").create_bucket(Bucket="files")


def test_iam_is_in_no_region():
    """A rule for one region stops IAM too, because AWS counts its requests to us-east-1."""
    only = {"Condition": {"StringNotEquals": {"aws:RequestedRegion": "eu-west-1"}}}
    with mock.AwsMock("eu-west-1", runner_policy=policy(ALL, {**ALL, "Effect": "Deny", **only})) as aws:
        there = {"region_name": "eu-west-1", "aws_access_key_id": "fake", "aws_secret_access_key": "fake"}
        ireland = lambda service: boto3.client(service, endpoint_url=aws.url, **there)
        ireland("sqs").create_queue(QueueName="q")
        assert "explicit deny" in refused(ireland("iam").create_role, RoleName="r", AssumeRolePolicyDocument="{}")[1]


def test_an_administrator_and_probes_are_not_checked():
    with mock.AwsMock(runner_policy=policy(allow("s3:*"))) as aws:
        aws.client("sqs").create_queue(QueueName="q")
        assert aws.rights() == []
        assert refused(pipeline(aws, "sqs").create_queue, QueueName="q2")
        assert [r[0] for r in aws.rights()] == ["refused"]


def test_a_key_can_let_the_pipeline_in_by_itself():
    me = {"Sid": "Me", "Effect": "Allow", "Action": "kms:*", "Resource": "*", "Principal": {"AWS": rights.ME}}
    root = {**me, "Principal": {"AWS": f"arn:aws:iam::{A}:root"}}
    with mock.AwsMock(runner_policy=policy(allow("s3:*"))) as aws:
        named, trusted = (
            aws.client("kms").create_key(Policy=json.dumps(policy(s)))["KeyMetadata"]["KeyId"] for s in (me, root)
        )
        pipeline(aws, "kms").describe_key(KeyId=named)
        assert refused(pipeline(aws, "kms").describe_key, KeyId=trusted)[0] == "AccessDeniedException"


def test_not_sure_lets_through_and_tells():
    owner = {"Condition": {"StringEquals": {"aws:ResourceTag/team": "shop"}}}
    with mock.AwsMock(runner_policy=policy(allow("sqs:*", **owner))) as aws:
        pipeline(aws, "sqs").create_queue(QueueName="q")
        assert "not sure, please check: sqs:CreateQueue on arn:aws:sqs" in cli.summary(aws.rights())


def test_an_operation_without_an_entry_is_told():
    with mock.AwsMock(runner_policy=policy(allow("s3:*"))) as aws:
        pipeline(aws, "secretsmanager").create_secret(Name="s", SecretString="x")
        assert "not checked, no rule for it: secretsmanager:CreateSecret" in cli.summary(aws.rights())


# --- policy files ------------------------------------------------------------------------------------------------------


def test_policies_as_aws_prints_them(tmp_path):
    p, f = policy(ALL), tmp_path / "p.json"
    for text in (p, {"RoleName": "r", "PolicyName": "p", "PolicyDocument": p}, {"PolicyVersion": {"Document": p}}):
        f.write_text(json.dumps(text))
        assert rights.document(f) == p


@pytest.mark.parametrize(
    "text, words",
    [
        (None, "No such file"),
        ("{", "Expecting"),
        ("{}", "A policy has a Statement"),
        (json.dumps(policy({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "*"})), "trust policy"),
        (json.dumps(policy({"Action": "*", "Resource": "*"})), "without Effect"),
    ],
)
def test_a_file_without_a_policy_is_refused(tmp_path, capsys, text, words):
    f = tmp_path / "p.json"
    if text is not None:
        f.write_text(text)
    assert cli.main(["run", "--runner-policy", str(f), "--", "true"]) == 2
    assert words in capsys.readouterr().err


def test_a_boundary_needs_a_policy():
    with pytest.raises(rights.NotReadable, match="boundary alone"):
        mock.AwsMock(runner_boundary=policy(ALL))


def test_the_real_account_number_becomes_that_of_the_mock():
    real = policy(allow("sqs:*", "arn:aws:sqs:us-east-1:222233334444:shop-*"))
    with mock.AwsMock(runner_policy=real) as aws:
        pipeline(aws, "sqs").create_queue(QueueName="shop-1")
        assert refused(pipeline(aws, "sqs").create_queue, QueueName="other")
    two = policy(allow("*", ["arn:aws:sqs:us-east-1:222233334444:a", "arn:aws:sqs:us-east-1:333344445555:b"]))
    with pytest.raises(rights.NotReadable, match="2 accounts"):
        mock.AwsMock(runner_policy=two)


# --- with Terraform ----------------------------------------------------------------------------------------------------

GOOD = json.loads((EXAMPLE / "runner-policy.json").read_text())
OWN_ROLE = """
resource "aws_iam_role" "own" {
  name               = "shop-own"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [] })
}
"""


def less(action):
    text = json.loads(json.dumps(GOOD))
    for s in text["Statement"]:
        s["Action"] = [a for a in rights.listed(s["Action"]) if a != action]
    return policy(*[s for s in text["Statement"] if s["Action"]])


# what is changed: (policy, change of a file, the action that is refused)
CASES = {
    "good": (GOOD, None, None),
    "may not create": (less("dynamodb:CreateTable"), None, "dynamodb:CreateTable"),
    "may not set tags": (less("dynamodb:TagResource"), None, "dynamodb:TagResource"),
    "may not read": (less("lambda:GetFunctionCodeSigningConfig"), None, "lambda:GetFunctionCodeSigningConfig"),
    "no role may be passed": (less("iam:PassRole"), None, "iam:PassRole"),
    "may not delete": (less("logs:DeleteLogGroup"), None, "logs:DeleteLogGroup"),
    # the next two were also tried in a pipeline on real AWS, with the same result: see docs/evidence.md
    "role not on the list": (GOOD, ("tests/by-hand/main.tf", '"shop-app"', '"shop-other"'), "iam:PassRole"),
    "code creates a role": (GOOD, ("main.tf", 'variable "name"', OWN_ROLE + 'variable "name"'), "iam:CreateRole"),
}


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    folder = tmp_path_factory.mktemp("pipeline")
    first = shutil.copytree(EXAMPLE, folder / "first", ignore=shutil.ignore_patterns(".terraform*", "*.zip"))
    init = subprocess.run([mock.terraform_program(), "init", "-input=false"], cwd=first, capture_output=True, text=True)
    assert init.returncode == 0, init.stderr

    def one(name):
        text, change, _ = CASES[name]
        place = shutil.copytree(first, folder / name.replace(" ", "-"), symlinks=True)
        (place / "runner-policy.json").write_text(json.dumps(text))
        if change:
            path, old, new = change
            before = (place / path).read_text()
            assert old in before
            (place / path).write_text(before.replace(old, new, 1))
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "mockkit_terraform.cli",
                "test",
                "-no-color",
                "--runner-policy",
                "runner-policy.json",
            ],
            cwd=place,
            capture_output=True,
            text=True,
        )
        return done.returncode, done.stdout + done.stderr

    with ThreadPoolExecutor(4) as pool:
        return dict(zip(CASES, pool.map(one, CASES), strict=True))


@needs_terraform
@pytest.mark.parametrize("name", CASES)
def test_terraform_as_the_pipeline(runs, name):
    code, text = runs[name]
    action = CASES[name][2]
    if action is None:
        assert code == 0 and "18 actions allowed, 0 refused" in text, text
    else:
        assert code == 1 and f"  refused: {action} on arn:aws:" in text, text
        assert f"is not authorized to perform: {action}" in re.sub(r"[\s│]+", " ", text), text
        assert "1 refused" in text, text


@needs_terraform
def test_the_policy_of_the_example_holds_nothing_too_much(runs):
    """Each action of the policy is used, so the example is the smallest policy that works."""
    text = runs["good"][1]
    assert f"{len({a for s in GOOD['Statement'] for a in rights.listed(s['Action'])})} actions allowed" in text, text


@needs_terraform
def test_the_report_in_the_guide_is_real(runs):
    guide = (HERE.parent / "docs/pipeline-rights.md").read_text()
    text = runs["no role may be passed"][1]
    report = re.search(r"^Rights of the pipeline.*\n(  .*\n)+", text, re.M)[0]
    assert report in guide, text
    words = re.search(r"`(is not authorized to perform: [^`]+)`", guide)[1]
    assert words in re.sub(r"[\s│]+", " ", text)
