# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

First version, taken from [terraform-testing-lab](https://github.com/phungmanhcuong/terraform-testing-lab).

- **Added**
  - The mock: moto 5.2.7 with rules for 22 services, compared with 159 recorded flows of real AWS.
  - `mockkit-terraform test`, `run`, `serve` and `provider`.
  - `--runner-policy` and `--runner-boundary`: refuses what the role of a pipeline may not do, and reports it
    ([guide](docs/pipeline-rights.md)). In Python: `AwsMock(runner_policy=...)` and `rights()`.
  - The pytest fixture `aws_mock`.
  - Documents after the model of mockkit: guides, a reference, a page of all compared operations and refusals, and tests that
    keep them true.
- **Fixed**
  - `--runner-policy`: a rule for one region (`aws:RequestedRegion`) also counts for IAM and CloudFront, whose requests always
    belong to `us-east-1`.
- **Changed**
  - The README said that an ARM server with an Intel image is refused. That is so for Auto Scaling groups only
    ([limits](docs/limits.md#services)).
