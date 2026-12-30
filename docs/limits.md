# What it cannot do

A green test here is strong evidence, no proof. Run your most important flows on a real test account too. Which test for what:
[Which test, when](which-test.md).

| Question | Answer here |
|---|---|
| May my pipeline create this? | [Only if you give its policy](#rights) |
| Is every service like AWS? | [35 services, the recorded operations](#services) |
| Does my code run? | [No](#nothing-really-runs) |
| How long does it take on AWS? | [Only roughly](#time) |

## Rights

**Without `--runner-policy`, your own rights are not checked:** whoever runs Terraform is an administrator. With it, each request is
checked against the policy of your pipeline: [how, and what stays open](pipeline-rights.md#what-it-does-not-know).

| Checked | Not checked |
|---|---|
| Policies of keys, queues and workflow roles; who may use a Lambda, workflow or trail role | Permissions that AWS needs behind the scenes, beside `iam:PassRole` and tags |
| Names of roles in trust policies and in key policies | Names of roles in other policies |

## Services

Only the [operations in the recordings](services.md) were compared with AWS. The rest is of two kinds:

| | Where the answers come from |
|---|---|
| Networks, APIs and sign-in: [the right column of this table](networks.md#resources) | AWS's documentation. At the first look 91.2% of such values were the same as on AWS |
| Everything else | Plain moto |

An operation that neither has is refused at once with `NotInMockkitTerraform`.

**A rule covers what was recorded, not all of its kin.** Known example: an Auto Scaling group with ARM servers and an Intel
image is refused, a single `aws_instance` with the same mistake is not, because it was never recorded.

**Images:** only a part of AWS's machine images is known.

## Nothing really runs

No Lambda code, no containers, no servers, no website. Step Functions carries out steps on DynamoDB. S3 replication does not
copy files to another region; copies of DynamoDB tables work.

## Time

| | On AWS | Here |
|---|---|---|
| An alarm is checked after | 15 to more than 70 seconds | one fixed time |
| A server has ended after | 22 to 58 seconds | one fixed time |

A role that does not exist takes two minutes to be reported: the AWS provider repeats this request, on real AWS too.

## Programs and systems

- Windows and OpenTofu were not tested.
- If `mockkit-terraform test` is ended from outside with `kill`, Terraform and the mock may keep running. Ctrl+C in the terminal
  reaches all of them.
- The recordings are from 30 December 2026, with Terraform 1.17.3 and AWS provider 6.75.0. AWS changes.
