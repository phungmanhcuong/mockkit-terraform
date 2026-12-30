# Contributing

Thanks for helping. The most useful thing you can send is an answer of real AWS that the mock gives differently: the request,
the status, and the exact words. Take account numbers and names out first.

## Set up

You need [uv](https://docs.astral.sh/uv/), git and Terraform 1.11 or later. No AWS account: every test runs offline, except that
Terraform downloads the AWS provider once.

```bash
git clone https://github.com/phungmanhcuong/mockkit-terraform && cd mockkit-terraform
uv sync
```

## Check your change

```bash
uv run ruff check . && uv run ruff format --check .   # lint and format
terraform fmt -check -recursive                       # the Terraform files
uv run pytest                                         # recordings, commands, examples and documents
```

`tests/test_modules.py` takes most of the time. `MOCKKIT_MODULES="vpn dns"` runs only these modules, and
`uv run pytest --ignore tests/test_modules.py` all other tests.

CI runs the same on Python 3.10, 3.13 and 3.14, and the modules once. Tests that need Terraform are skipped where it is missing.

## Rules for changes

- **Real AWS decides.** Not the documentation, not what seems right. [Add a rule](docs/rules.md) says what a rule needs.
- **Test first.** A fix or feature comes with a test that fails without it.
- **Never change a recording** to make a test pass.
- **Say what is not known.** A gap that you find and do not close belongs into [limits](docs/limits.md).

## Docs

`docs/services.md`, the charts, the table of scores and the code blocks with a comment above them are generated. After changing
an example, a rule or a recording, run:

```bash
uv run python tools/measure.py      # only if a rule or a recording changed: about two minutes
uv run python tools/gen_docs.py
```

Two more tools need the network, and are only for the [rights of the pipeline](docs/pipeline-rights.md): `tools/rights_table.py` fetches
AWS's list of permissions, and `tools/ask_aws.py` asks the policy simulator of a real account. It creates nothing.

`tests/test_docs.py` fails when a generated part is out of date, a link is broken, or a message in a page is not the real one.
