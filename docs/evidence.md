# Evidence

How do we know that the mock answers like real AWS? 196 test flows ran on real AWS on 30 December 2026. Their requests are in
this repository, and the tests send them to the mock and compare the answers value by value.

```mermaid
flowchart LR
    A["real AWS<br/>30 December 2026"] -->|"196 flows"| R[("tests/recordings")]
    R -->|"the same requests"| M["the mock"]
    R -->|"answers of AWS"| C{"every value<br/>the same?"}
    M -->|"its answers"| C
```

## The result

<!-- generated: scores -->
| Recordings | Flows | moto alone | First look | Now |
|---|---|---|---|---|
| Good modules | 16 | 68.3% | - | 99.8% |
| Mistakes that AWS refused | 7 | 74.5% | - | 100.0% |
| Network services | 25 | 54.6% | - | 99.8% |
| Held back A | 31 | 77.3% | **98.8%** | 99.6% |
| Held back B | 40 | 56.7% | **98.5%** | 99.6% |
| Held back C | 65 | 63.1% | **98.2%** | 99.7% |
| Held back D | 12 | 48.7% | **91.2%** | 99.5% |
<!-- end -->

*First look* is the fair number for a flow that the mock has not seen: the rules were committed before anybody looked at the
recording, and it was scored once. After that, its differences became rules too.

The verdict of the tests, passed or failed, was the same on both sides for all 152 good versions and mistakes of the first 16 modules
that ran on both. With moto alone it was 147.

> [!NOTE]
> Held back A, B and C are variations of 16 modules: new, but not strangers. Held back D shows what happens to strangers: network modules
> whose rules were written from the documentation alone. **The first look is lower, 91.2%.**
> By service: [which AWS services were compared](services.md).

## Rights of the pipeline

[`--runner-policy`](pipeline-rights.md) decides what a policy allows. Three comparisons with real AWS:

| Compared | Result |
|---|---|
| 59 decisions, asked from AWS's policy simulator on 30 December 2026: wildcards, denies, conditions, tags, boundaries | 59 the same |
| All 196 recordings, sent by a pipeline that may do everything | Nothing refused; the exact resource was found for more than 98% of the permissions |
| Mistakes from a [GitLab pipeline on real AWS](https://github.com/phungmanhcuong/terraform-testing-lab/tree/main/gitlab-ci) on 27 December 2026: a role that may not be passed, code that creates a role | Both refused at the same step, for the same action |

Which permission an operation needs comes from AWS's own list. That a pipeline **without** one of them fails on AWS in the same
place was seen only for the mistakes of that pipeline.

## Check it yourself

| Command | What it does |
|---|---|
| `uv run pytest tests/test_like_real_aws.py` | All recordings, about one minute, no AWS login |
| `uv run pytest tests/test_modules.py` | Modules for more than 300 resources, with real Terraform: 5 to 15 minutes, no AWS login |
| `uv run pytest tests/test_rights.py` | The rights of the pipeline, about one minute, no AWS login |
| `uv run python tests/score.py plain seen` | moto alone on one set |
| `uv run python tests/score.py like-aws held-back-c` | The same with the rules |
| `uv run python tests/score.py like-aws seen kms --all` | One flow, with every difference |
| `uv run python tools/measure.py` | Measures the numbers of these pages again |

## What was recorded

The flows are the tests of [terraform-testing-lab](https://github.com/phungmanhcuong/terraform-testing-lab): 16 modules, the same modules
with one mistake each, and modules for networks, APIs and sign-in. Terraform and small probes created and used real resources through a recorder, and
deleted them after. How to record again is described [there](https://github.com/phungmanhcuong/terraform-testing-lab/tree/main/fidelity).

| Set | Used for |
|---|---|
| Good modules, mistakes that AWS refused | Writing the rules |
| Network services | Writing the rules for networks, APIs and sign-in |
| Held back A, B, C | The first look. Chosen by a fixed rule: odd and even numbers of the mistakes |
| Held back D | The first look at network modules that were written from the documentation. Five of them were corrected and recorded once more; the new recordings are in the set "network services" |

## What is compared

| Kind of value | Rule |
|---|---|
| Status, error code, error text, names, settings, numbers | Exactly the same |
| IDs that AWS makes up | Same form, and the same one stays the same one in all later answers |
| Times, request numbers, encrypted texts | There on both sides, same form |
| Lists | In any order, because AWS has none |
| Messages in a queue | One by one; none missing, none too many |

Of 27,448 requests, 15,371 are compared. The others:

| Requests | Why not |
|---|---|
| 6,591 | The same question again, with the same answer |
| 5,303 | An answer of a moment, such as "creating", when "ready" came later |
| 183 | AWS was busy, or the account had no room for one more network |

## Tests of the tests

- Changed values in a recording must be found.
- moto without the rules must fail.
- An empty comparison is an error.
- No account number, address, signed link or private key may be in a recording. They were replaced.
- The numbers on this page must be the ones that the recordings give today.
