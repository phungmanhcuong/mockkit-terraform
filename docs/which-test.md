# Which test, when

A test is good when it would notice a mistake in your module. This page helps you pick the cheapest one that does.

```mermaid
flowchart TB
    Q{"What can be<br/>wrong?"}
    Q -->|"a name, a type,<br/>a missing value"| V["<b>terraform validate</b><br/>and plan"]
    Q -->|"your own logic:<br/>count, conditions, names"| M["<b>mock_provider</b><br/>assert the plan"]
    Q -->|"AWS says no, the parts do<br/>not fit, a right is missing"| K["<b>mockkit-terraform</b><br/>create it and use it"]
    Q -->|"real code, speed,<br/>another service"| A["<b>real AWS</b><br/>a test account"]
```

| | `validate` | `mock_provider` | mockkit-terraform | Real AWS |
|---|---|---|---|---|
| Your logic: counts, conditions, names | | ✅ | ✅ | ✅ |
| AWS refuses a value | | | ✅ [compared operations](services.md) | ✅ |
| Parts work together: a message arrives, a file can be read | | | ✅ | ✅ |
| An upgrade keeps the data | | | ✅ | ✅ |
| Rights of your pipeline | | | ✅ [with its policy](pipeline-rights.md) | ✅ |
| Lambda code, containers, a website really run | | | | ✅ |
| Needs an account, costs money | no | no | no | yes |

`mock_provider` makes up the answers: no request is sent, so nothing can be refused, and nothing can be used. Other
simulators of AWS were not compared here.

**Use more than one.** Test your logic with `mock_provider`, every module with this mock, and your most important flows on a
real test account now and then.

## Tests that would not notice

| The test | Why it is weak | Better |
|---|---|---|
| has only `run "created" {}` | shows that AWS accepts it, not that it works | use it: send, store, read |
| asserts a value that stands in the module | repeats the code | assert what a user gets: `output.text == "hello"` |
| looks for one message | a second one, or a wrong one, goes unnoticed | compare the complete list |
| uses names written by hand | a wrong output goes unnoticed | take the names from `run.created.<output>` |
| never failed | nobody knows whether it can | break the module once |

Good mistakes to try: point a policy at another resource, take a permission away, rename a resource without a `moved` block,
swap two outputs.

## Rules for coding agents

Copy this into `CLAUDE.md` or `AGENTS.md`:

```markdown
## Tests of Terraform modules
- Run them with `uv run mockkit-terraform test --fast`. Never with real AWS keys.
- Each module has one `run` that creates it, and one that uses it through a helper module in `tests/`.
- The helper gets its names from the outputs of the module, never written by hand.
- Compare the complete result, not a part of it.
- To see that a test works, break the module once and watch it fail for the right reason.
- When the mock refuses something, read the message as an answer of AWS: correct the module, not the test.
- An operation that is not in docs/services.md of mockkit-terraform was not compared with AWS. Say so.
```
