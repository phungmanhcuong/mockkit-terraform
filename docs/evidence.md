# The evidence

[Back](../README.md)

```mermaid
flowchart LR
    a["Real AWS<br/>30 December 2026"] -->|"159 flows"| r[("tests/recordings")]
    r -->|"same requests"| m["the mock"]
    r -->|"answers of AWS"| c{"every value<br/>the same?"}
    m -->|"answers"| c
```

Run it: `uv run pytest tests/test_like_real_aws.py`, about one minute, no AWS login.

## What was recorded

The flows are the tests of [terraform-testing-lab](https://github.com/phungmanhcuong/terraform-testing-lab): 16 modules, and the same modules with one mistake each. Terraform and small probes created and used real resources through a recorder, and deleted them. How to record again is described [there](https://github.com/phungmanhcuong/terraform-testing-lab/tree/main/fidelity).

- **Good modules** and **mistakes that AWS refused** were used to write the rules.
- **Held back A, B, C** were chosen by a fixed rule (odd and even numbers of the mistakes), and scored once before anybody looked at them. After that, their differences became rules too. They are variations of the 16 modules: new, but not strangers.

## What is compared

| Kind of value | Rule |
|---|---|
| status, error code, error text, names, settings, numbers | exactly the same |
| IDs that AWS makes up | same form, and the same one stays the same one in all later answers |
| times, request numbers, encrypted texts | there on both sides, same form |
| lists | in any order, because AWS has none |
| messages in a queue | one by one; none missing, none too many |

Of 20,903 requests, 12,045 are compared. 5,633 were the same question again with the same answer, 3,056 were answers of a moment (such as "creating", when "ready" came later), and 169 times AWS was busy.

## Tests of the tests

- Changed values in a recording must be found.
- moto without the rules must fail.
- An empty comparison is an error.
- No account number, address, signed link or private key may be in a recording. They were replaced; `111122223333` is AWS's example number.

## See it yourself

```bash
uv run python tests/score.py plain seen            # moto alone
uv run python tests/score.py like-aws held-back-c  # with the rules
uv run python tests/score.py like-aws seen kms --all
```
