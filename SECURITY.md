# Security

## Your AWS account

Programs that mockkit-terraform starts get fake keys and the address of the mock, and none of your `AWS_` variables or files.
How, and the one case where a module could still reach a real account: [your own login](docs/how-it-works.md#your-own-login).

The mock checks no signatures and has no password. It listens on `127.0.0.1` only. Do not put it behind a public address.

## Recordings

`tests/recordings/` holds answers of real AWS services. Account numbers, names, addresses and owner IDs were replaced, and
signed links and private keys were taken out; a test looks for them. If you add a recording, read it before you commit it.

## Reporting a vulnerability

Please do not put exploit details in a public issue. Open an issue titled "Security contact" with no details, and
the maintainer will reply with a private channel. Then send the version or commit, what you observed, and how to
reproduce it.
