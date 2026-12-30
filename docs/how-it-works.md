# How it works

## The way of a request

```mermaid
sequenceDiagram
    autonumber
    participant T as Terraform, AWS provider
    participant K as mockkit-terraform
    participant M as moto
    T->>K: request, as to AWS
    K->>K: which service and operation? (models of botocore)
    K->>K: with --runner-policy: may the pipeline do this?
    K->>K: rules before: would AWS refuse it?
    alt AWS would refuse it
        K-->>T: the error of AWS
    else
        K->>M: the request
        M-->>K: the answer
        K->>K: rules after: correct what AWS answers in another way
        K-->>T: the answer, in the format of the service
    end
```

| Part | Does |
|---|---|
| moto | Keeps the state: which resources exist, what is in them |
| [Rules](rules.md) | Refuse, correct or answer. One file for each service or group in `src/mockkit_terraform/rules/` |
| botocore's models | Read the requests and write the answers in the format of each service |

Requests to one service are handled one after the other, because Terraform sends many at once and only one of them may get a
name. Step Functions is the exception: a workflow waits for its own steps.

A request whose operation is not known, or that has no signature, goes to moto as it is.

If moto does not have the operation either, the answer is `NotInMockkitTerraform`, an error of the request. As an error of the server,
Terraform would repeat it for minutes. A mistake in a rule is reported the same way, as `MistakeInMockkitTerraform`.

## Your own login

```mermaid
flowchart LR
    Y["your shell:<br/>AWS_PROFILE, keys, ~/.aws"] --x P["terraform, probes"]
    K["mockkit-terraform:<br/>fake keys, address of the mock"] --> P
    P --> M["127.0.0.1"]
```

Programs that mockkit-terraform starts get no variable of yours that begins with `AWS_`, and do not find the files in `~/.aws`.
The mock listens on `127.0.0.1` only, so other computers cannot reach it.

> [!WARNING]
> A module with its own keys **and** its own `endpoints` in a provider block could still reach a real account. Keep both out of modules.

## The fast end

`terraform test` deletes all resources at the end, one after the other, and waits for each as on AWS. With `--fast`,
mockkit-terraform counts the `run` blocks and reads the output. When all have passed, it stops Terraform, its providers and
the mock. If one failed, it waits, because Terraform prints the reason at the end.

## Time

Some things take time on AWS, and here too: the name of a deleted table stays taken for some seconds, and a table is
`CREATING` before it is `ACTIVE`. The mock uses fixed times ([limits](limits.md#time)).
