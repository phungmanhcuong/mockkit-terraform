# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

First version, taken from [terraform-testing-lab](https://github.com/phungmanhcuong/terraform-testing-lab).

- **Added**
  - The mock: moto 5.2.7 with rules for 35 services that were compared with 196 recorded flows of real AWS.
  - Networks, APIs and sign-in: Network Firewall, VPC and its gateways and endpoints, transit gateways, VPN, Verified Access, Direct Connect,
    Network Manager and Cloud WAN, load balancers for TCP and firewalls, PrivateLink, IPAM, Route 53 with Resolver, DNS firewall and
    Profiles, Cloud Map, WAF, Shield, Firewall Manager, VPC Lattice, Global Accelerator, Recovery Controller, network monitors, API
    Gateway, Cognito and GuardDuty ([what was compared with AWS and what was not](docs/networks.md)).
  - The policies of AWS, like `AWSLambdaBasicExecutionRole`, can be attached to roles.
  - `mockkit-terraform test`, `run`, `serve` and `provider`.
  - `--runner-policy` and `--runner-boundary`: refuses what the role of a pipeline may not do, and reports it
    ([guide](docs/pipeline-rights.md)). In Python: `AwsMock(runner_policy=...)` and `rights()`.
  - The pytest fixture `aws_mock`.
  - Documents after the model of mockkit: guides, a reference, a page of all compared operations and refusals, and tests that
    keep them true.
- **Fixed**
  - `--runner-policy`: a rule for one region (`aws:RequestedRegion`) also counts for IAM and CloudFront, whose requests always
    belong to `us-east-1`.
  - A request that neither moto nor a rule can answer ends at once with `NotInMockkitTerraform`. Terraform used to repeat it for minutes.
  - Classic load balancers were taken for the new ones.
- **Changed**
  - The README said that an ARM server with an Intel image is refused. That is so for Auto Scaling groups only
    ([limits](docs/limits.md#services)).
