# May my pipeline do this?

A module can be right, and `terraform apply` still fails in CI: the role of the runner lacks a permission. A plan does not
show it, because a plan creates nothing. Give the mock the policy of that role, and the test fails before AWS does.

```mermaid
flowchart LR
    T["terraform test<br/><code>command = apply</code>"] --> K{{"the mock"}}
    P[/"runner-policy.json"/] --> K
    K -->|"allowed"| G["creates it"]
    K -->|"not allowed"| R["<b>AccessDenied</b><br/>names the action and the resource"]
```

```bash
uv run mockkit-terraform test --runner-policy runner-policy.json
```

Without `iam:PassRole` in the policy, Terraform stops with
`is not authorized to perform: iam:PassRole on resource: arn:aws:iam::111122223333:role/shop-app`, and the report at the end says:

```text
Rights of the pipeline: 13 actions allowed, 1 refused.
  refused: iam:PassRole on arn:aws:iam::111122223333:role/shop-app
```

## 1. Get the policy

Somebody who may read IAM does this once, and again when the role changes:

```bash
aws iam list-role-policies --role-name my-runner            # policies inside of the role
aws iam get-role-policy --role-name my-runner --policy-name main > runner-policy.json

aws iam list-attached-role-policies --role-name my-runner   # managed policies
aws iam get-policy-version --policy-arn <arn> --version-id <version> > runner-policy-2.json
```

These files work as they are. Give `--runner-policy` once for each file. The number of your account is read as `111122223333`,
the account of the mock. If the policies name more than one account, write `111122223333` for that of the pipeline.

> [!TIP]
> A policy tells a reader a lot about your account. In a public repository, replace names and numbers first.

If a permissions boundary or a rule of your organization limits the role, add it with `--runner-boundary`. It must allow each
action too.

## 2. Say what the pipeline does not make

Everything in the test is checked, except what comes with the access key `admin`. Use it for things that exist before the
pipeline runs, such as a role made by hand, and for probes. The [example](../examples/pipeline) has one provider for each:

<!-- file: examples/pipeline/tests/pipeline.tftest.hcl -->
```hcl
# The pipeline: checked against runner-policy.json
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
}

# An administrator: may do everything
provider "aws" {
  alias                       = "by_hand"
  region                      = "us-east-1"
  access_key                  = "admin"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
}

run "role_made_by_hand" {
  module {
    source = "./tests/by-hand"
  }

  providers = {
    aws = aws.by_hand
  }
}

run "the_pipeline_can_deploy" {
  variables {
    name     = "shop-orders"
    role_arn = run.role_made_by_hand.arn
  }
}
```

Leave `--fast` out: the pipeline must be able to delete as well, and only a test that deletes shows it.

## 3. In GitLab CI

No AWS login is needed, so this can run in every merge request:

```yaml
pipeline-rights:
  image: python:3.13
  script:
    - pip install uv && uv sync --locked
    - uv run mockkit-terraform test --runner-policy runner-policy.json
```

The job also needs Terraform and `terraform init`. This snippet was not run in GitLab.

The file can be older than the role. A job that is logged in to AWS can ask AWS itself, before the real apply. The role then
needs `iam:SimulatePrincipalPolicy` for itself:

```bash
aws iam simulate-principal-policy --policy-source-arn "$RUNNER_ROLE_ARN" \
  --action-names lambda:CreateFunction dynamodb:CreateTable \
  --query 'EvaluationResults[?EvalDecision!=`allowed`].[EvalActionName,EvalDecision]' --output text
```

It prints what is not allowed. For permissions on single resources, add `--resource-arns`.

## What the report says

| Line | Meaning |
|---|---|
| `refused` | No policy allows it, or one denies it. If the test passed all the same, Terraform can live without this answer |
| `not sure, please check` | The decision hangs on something that the mock does not know, such as a condition on the tags of a resource. The request passed |
| `not checked, no rule for it` | AWS's list has no clear entry for this operation, or the service is not one of the [22](services.md). The request passed |
| `Nothing was deleted` | `--fast` was used, so rights to delete are not known |

## What it knows

| Question | Where the answer comes from |
|---|---|
| Which permissions does an operation need? | The [list that AWS publishes for programs](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html), kept in the package |
| Which resource is it about? | The request, and what exists in the mock |
| What does the policy say? | Own code, compared with [59 answers of real AWS](evidence.md#rights-of-the-pipeline) |

Beside the action itself, it asks for `iam:PassRole` when a role is handed to a service, and for the permission to set tags.

## What it does not know

**A green test is no promise that AWS allows it.** These are not checked:

- Other permissions that AWS asks for behind the scenes. Known example: the first load balancer or ECS cluster of an account can need
  `iam:CreateServiceLinkedRole`, and an Auto Scaling group with a launch template can need `ec2:RunInstances`.
- Policies of buckets, queues, topics and keys that refuse the role. Keys are the exception: their policy is always checked.
- Conditions on facts outside of the request: tags of existing resources, IP addresses, the time. They are reported as *not sure*.
- Whether the runner can sign in at all: the trust policy of the role.
- The exact words of the refusal, for most services.
