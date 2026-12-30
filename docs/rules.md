# Add a rule

[Back](../README.md)

A rule says where AWS answers in another way than moto. It lives in `src/mockkit_terraform/rules/`, in the file of its service. There are three kinds:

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

`call.params` is what was asked, `call.answer` what the program will get, `call.state()` the state of moto for this service and region.

1. **Start with an answer of real AWS,** not with the documentation. Write its exact words.
2. **Write the rule for all names,** never for one recording.
3. **Run the recordings:** `uv run pytest`. They must stay at 99% or more.
