"""Asks real AWS what a policy allows, and keeps the answers: tests/rights/answers.json.

    uv run --with boto3 python tools/ask_aws.py      needs an AWS login with iam:SimulateCustomPolicy

It only asks (SimulateCustomPolicy): nothing is created or changed, and it costs nothing. The policies are made up and hold
the example account 111122223333. tests/test_rights.py then checks that rights.py decides the same.
"""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import boto3

TARGET = Path(__file__).resolve().parent.parent / "tests/rights/answers.json"
A = "111122223333"
TABLE, ROLE, FN = (
    f"arn:aws:dynamodb:us-east-1:{A}:table/",
    f"arn:aws:iam::{A}:role/",
    f"arn:aws:lambda:us-east-1:{A}:function:",
)


def st(effect="Allow", action="*", resource="*", **more):
    return {"Effect": effect, "Action": action, "Resource": resource, **more}


def when(kind, key, *values):
    return {"Condition": {kind: {key: list(values) if len(values) > 1 else values[0]}}}


def without(statement, *names, **more):
    return {**{k: v for k, v in statement.items() if k not in names}, **more}


LAMBDA = when("StringEquals", "iam:PassedToService", "lambda.amazonaws.com")
TEAM = lambda kind, *v: when(kind, "aws:RequestTag/team", *v)
KEYS = lambda kind, *v: when(kind, "aws:TagKeys", *v)
EAST = {"aws:requestedregion": "us-east-1"}
# (name, statements, statements of a boundary or None, action, resource, context)
CASES = [
    (
        "exact",
        [st(action="dynamodb:CreateTable", resource=TABLE + "shop")],
        None,
        "dynamodb:CreateTable",
        TABLE + "shop",
        {},
    ),
    ("another action", [st(action="dynamodb:CreateTable")], None, "dynamodb:DeleteTable", TABLE + "shop", {}),
    (
        "small letters in the action",
        [st(action="DynamoDB:createtable")],
        None,
        "dynamodb:CreateTable",
        TABLE + "shop",
        {},
    ),
    ("star in the action", [st(action="dynamodb:Describe*")], None, "dynamodb:DescribeTable", TABLE + "shop", {}),
    ("star in the action, other", [st(action="dynamodb:Describe*")], None, "dynamodb:CreateTable", TABLE + "shop", {}),
    ("question mark", [st(action="s3:Get?bject")], None, "s3:GetObject", "arn:aws:s3:::b/k", {}),
    ("list of actions", [st(action=["s3:GetObject", "s3:PutObject"])], None, "s3:PutObject", "arn:aws:s3:::b/k", {}),
    ("name begins right", [st(resource=TABLE + "shop-*")], None, "dynamodb:CreateTable", TABLE + "shop-a", {}),
    ("name begins wrong", [st(resource=TABLE + "shop-*")], None, "dynamodb:CreateTable", TABLE + "store", {}),
    ("large letters in the resource", [st(resource=TABLE + "Shop")], None, "dynamodb:CreateTable", TABLE + "shop", {}),
    (
        "another region",
        [st(resource=TABLE + "*")],
        None,
        "dynamodb:CreateTable",
        TABLE.replace("us-east-1", "eu-west-1") + "a",
        {},
    ),
    ("any region", [st(resource=TABLE.replace("us-east-1", "*") + "*")], None, "dynamodb:CreateTable", TABLE + "a", {}),
    (
        "star goes over a slash",
        [st(resource="arn:aws:s3:::b/in*")],
        None,
        "s3:GetObject",
        "arn:aws:s3:::b/in/a/b.csv",
        {},
    ),
    ("bucket is not its objects", [st(resource="arn:aws:s3:::b")], None, "s3:GetObject", "arn:aws:s3:::b/k", {}),
    ("objects are not the bucket", [st(resource="arn:aws:s3:::b/*")], None, "s3:ListBucket", "arn:aws:s3:::b", {}),
    (
        "list needs a star",
        [st(action="ec2:DescribeVpcs", resource=f"arn:aws:ec2:us-east-1:{A}:vpc/*")],
        None,
        "ec2:DescribeVpcs",
        "*",
        {},
    ),
    (
        "a new thing",
        [st(resource=f"arn:aws:ec2:us-east-1:{A}:vpc/*")],
        None,
        "ec2:CreateVpc",
        f"arn:aws:ec2:us-east-1:{A}:vpc/*",
        {},
    ),
    (
        "a new thing, one ID allowed",
        [st(resource=f"arn:aws:ec2:us-east-1:{A}:vpc/vpc-1")],
        None,
        "ec2:CreateVpc",
        f"arn:aws:ec2:us-east-1:{A}:vpc/*",
        {},
    ),
    ("deny wins", [st(), st("Deny", "dynamodb:DeleteTable")], None, "dynamodb:DeleteTable", TABLE + "a", {}),
    (
        "deny of another resource",
        [st(), st("Deny", "dynamodb:DeleteTable", TABLE + "b")],
        None,
        "dynamodb:DeleteTable",
        TABLE + "a",
        {},
    ),
    ("only a deny", [st("Deny", "s3:*")], None, "dynamodb:CreateTable", TABLE + "a", {}),
    ("all but one action", [without(st(), "Action", NotAction="iam:*")], None, "dynamodb:CreateTable", TABLE + "a", {}),
    ("all but this action", [without(st(), "Action", NotAction="iam:*")], None, "iam:CreateRole", ROLE + "a", {}),
    (
        "all but one resource",
        [without(st(), "Resource", NotResource=TABLE + "prod")],
        None,
        "dynamodb:DeleteTable",
        TABLE + "a",
        {},
    ),
    (
        "all but this resource",
        [without(st(), "Resource", NotResource=TABLE + "prod")],
        None,
        "dynamodb:DeleteTable",
        TABLE + "prod",
        {},
    ),
    (
        "deny all but one region, right",
        [
            st(),
            without(
                st("Deny"), "Action", NotAction="iam:*", **when("StringNotEquals", "aws:RequestedRegion", "us-east-1")
            ),
        ],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        EAST,
    ),
    (
        "deny all but one region, wrong",
        [
            st(),
            without(
                st("Deny"), "Action", NotAction="iam:*", **when("StringNotEquals", "aws:RequestedRegion", "eu-west-1")
            ),
        ],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        EAST,
    ),
    (
        "pass a role on the list",
        [st(action="iam:PassRole", resource=ROLE + "app", **LAMBDA)],
        None,
        "iam:PassRole",
        ROLE + "app",
        {"iam:passedtoservice": "lambda.amazonaws.com"},
    ),
    (
        "pass a role to another service",
        [st(action="iam:PassRole", resource=ROLE + "app", **LAMBDA)],
        None,
        "iam:PassRole",
        ROLE + "app",
        {"iam:passedtoservice": "ec2.amazonaws.com"},
    ),
    (
        "pass a role not on the list",
        [st(action="iam:PassRole", resource=ROLE + "app", **LAMBDA)],
        None,
        "iam:PassRole",
        ROLE + "other",
        {"iam:passedtoservice": "lambda.amazonaws.com"},
    ),
    (
        "tag is right",
        [st(**TEAM("StringEquals", "shop"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:requesttag/team": "shop"},
    ),
    (
        "tag has another value",
        [st(**TEAM("StringEquals", "shop"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:requesttag/team": "Shop"},
    ),
    ("tag is missing", [st(**TEAM("StringEquals", "shop"))], None, "dynamodb:CreateTable", TABLE + "a", {}),
    (
        "tag is missing, if exists",
        [st(**TEAM("StringEqualsIfExists", "shop"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {},
    ),
    (
        "tag, one of two values",
        [st(**TEAM("StringEquals", "shop", "pay"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:requesttag/team": "pay"},
    ),
    (
        "tag, letters do not matter",
        [st(**TEAM("StringEqualsIgnoreCase", "SHOP"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:requesttag/team": "shop"},
    ),
    (
        "tag like",
        [st(**TEAM("StringLike", "sh*"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:requesttag/team": "shop"},
    ),
    (
        "tag not like",
        [st(**TEAM("StringNotLike", "sh*"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:requesttag/team": "shop"},
    ),
    ("tag not equal, missing", [st(**TEAM("StringNotEquals", "shop"))], None, "dynamodb:CreateTable", TABLE + "a", {}),
    ("deny without a tag", [st(), st("Deny", **TEAM("Null", "true"))], None, "dynamodb:CreateTable", TABLE + "a", {}),
    (
        "deny without a tag, there is one",
        [st(), st("Deny", **TEAM("Null", "true"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:requesttag/team": "shop"},
    ),
    (
        "only these tag names",
        [st(**KEYS("ForAllValues:StringEquals", "team", "cost"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:tagkeys": ["team", "cost"]},
    ),
    (
        "a tag name too many",
        [st(**KEYS("ForAllValues:StringEquals", "team"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:tagkeys": ["team", "cost"]},
    ),
    (
        "only these tag names, none given",
        [st(**KEYS("ForAllValues:StringEquals", "team"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {},
    ),
    (
        "one of the tag names",
        [st(**KEYS("ForAnyValue:StringEquals", "team"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:tagkeys": ["team", "cost"]},
    ),
    (
        "one of the tag names, none given",
        [st(**KEYS("ForAnyValue:StringEquals", "team"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {},
    ),
    (
        "none of the tag names",
        [st(**KEYS("ForAllValues:StringNotEquals", "secret"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:tagkeys": ["team", "secret"]},
    ),
    (
        "any but one tag name",
        [st(**KEYS("ForAnyValue:StringNotEquals", "secret"))],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:tagkeys": ["team", "secret"]},
    ),
    (
        "role only with a boundary",
        [
            st(
                action="iam:CreateRole",
                **when("StringEquals", "iam:PermissionsBoundary", f"arn:aws:iam::{A}:policy/limit"),
            )
        ],
        None,
        "iam:CreateRole",
        ROLE + "a",
        {"iam:permissionsboundary": f"arn:aws:iam::{A}:policy/limit"},
    ),
    (
        "role without the boundary",
        [
            st(
                action="iam:CreateRole",
                **when("StringEquals", "iam:PermissionsBoundary", f"arn:aws:iam::{A}:policy/limit"),
            )
        ],
        None,
        "iam:CreateRole",
        ROLE + "a",
        {},
    ),
    (
        "attach only one policy",
        [st(action="iam:AttachRolePolicy", **when("ArnEquals", "iam:PolicyARN", "arn:aws:iam::aws:policy/ReadOnly*"))],
        None,
        "iam:AttachRolePolicy",
        ROLE + "a",
        {"iam:policyarn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
    ),
    (
        "attach another policy",
        [st(action="iam:AttachRolePolicy", **when("ArnLike", "iam:PolicyARN", "arn:aws:iam::aws:policy/ReadOnly*"))],
        None,
        "iam:AttachRolePolicy",
        ROLE + "a",
        {"iam:policyarn": "arn:aws:iam::aws:policy/AdministratorAccess"},
    ),
    (
        "attach any but one",
        [
            st(
                action="iam:AttachRolePolicy",
                **when("ArnNotEquals", "iam:PolicyARN", "arn:aws:iam::aws:policy/AdministratorAccess"),
            )
        ],
        None,
        "iam:AttachRolePolicy",
        ROLE + "a",
        {"iam:policyarn": "arn:aws:iam::aws:policy/AdministratorAccess"},
    ),
    (
        "two conditions, one fails",
        [st(Condition={"StringEquals": {"aws:RequestTag/team": "shop", "aws:RequestedRegion": "eu-west-1"}})],
        None,
        "dynamodb:CreateTable",
        TABLE + "a",
        {"aws:requesttag/team": "shop", **EAST},
    ),
    (
        "only over TLS",
        [st(**when("Bool", "aws:SecureTransport", "true"))],
        None,
        "lambda:CreateFunction",
        FN + "a",
        {"aws:securetransport": "true"},
    ),
    ("boundary allows it too", [st()], [st(action="dynamodb:*")], "dynamodb:CreateTable", TABLE + "a", {}),
    ("boundary does not allow it", [st()], [st(action="s3:*")], "dynamodb:CreateTable", TABLE + "a", {}),
    ("boundary alone", [st(action="s3:*")], [st()], "dynamodb:CreateTable", TABLE + "a", {}),
    ("boundary denies it", [st()], [st(), st("Deny", "dynamodb:*")], "dynamodb:CreateTable", TABLE + "a", {}),
]


def ask(case):
    name, policy, boundary, action, resource, context = case
    text = lambda statements: json.dumps({"Version": "2012-10-17", "Statement": statements})
    entries = [
        {
            "ContextKeyName": k,
            "ContextKeyValues": v if isinstance(v, list) else [v],
            "ContextKeyType": "stringList" if isinstance(v, list) else "string",
        }
        for k, v in context.items()
    ]
    more = {"PermissionsBoundaryPolicyInputList": [text(boundary)]} if boundary else {}
    got = boto3.client("iam", region_name="us-east-1").simulate_custom_policy(
        PolicyInputList=[text(policy)], ActionNames=[action], ResourceArns=[resource], ContextEntries=entries, **more
    )["EvaluationResults"]
    assert len(got) == 1
    return {
        "name": name,
        "policy": policy,
        "boundary": boundary,
        "action": action,
        "resource": resource,
        "context": context,
        "aws": got[0]["EvalDecision"],
    }


if __name__ == "__main__":
    assert len({c[0] for c in CASES}) == len(CASES)
    boto3.client("iam", region_name="us-east-1")  # the session is made once, before the threads
    with ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(ask, CASES))
    TARGET.parent.mkdir(exist_ok=True)
    TARGET.write_text("[\n" + ",\n".join(json.dumps(a) for a in answers) + "\n]\n")
    print(len(answers), "answers kept")
