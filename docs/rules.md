# Add a rule

A rule says where AWS answers in another way than moto. It lives in `src/mockkit_terraform/rules/`, in the file of its service.

```mermaid
flowchart TB
    Q{"What does<br/>AWS do?"}
    Q -->|"refuses what moto accepts"| B["@before"]
    Q -->|"answers with other values"| A["@after"]
    Q -->|"answers, and moto cannot"| I["@instead"]
```

```python
@before("sqs", "CreateQueue")
def same_kind(call):
    """Looks at the request, and may refuse it like AWS."""
    if ...:
        raise Refuse("InvalidParameterValue", "the words of AWS", 400)


@after("s3", "HeadBucket")
def head(call):
    """Corrects the answer of moto."""
    call.answer["BucketArn"] = "arn:aws:s3:::" + call.uri["Bucket"]


@instead("events", "TestEventPattern")
def pattern(call):
    """Answers where moto has nothing."""
    return {"Result": True}
```

| In a rule | Is |
|---|---|
| `call.params` | What was asked |
| `call.answer` | What the program will get; an `@after` rule changes it |
| `call.state()` | The state of moto for this service and region |
| `raise Refuse(code, message, status)` | The error that the program gets |
| `raise Ready(answer)` | The complete answer already, from a `@before` rule |

## What a new rule needs

1. **An answer of real AWS,** with its exact words. If there is only the documentation, say so in the rule.
2. **A rule for all names,** never for one recording.
3. **A test** that fails without it.
4. **The recordings:** `uv run pytest`. Each set must stay at 99% or more.

## moto is fixed to one version

The rules change the inside of moto, so `pyproject.toml` names exactly one version, 5.2.7. For a new one: change the number, run
the recordings, correct what differs, then run `uv run python tools/measure.py`.
