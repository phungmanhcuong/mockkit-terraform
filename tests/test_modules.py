"""Modules for resources that no recording covers. Each is created, changed and deleted by real Terraform on the mock.

They show that the resources work, not that the answers are those of real AWS: see docs/limits.md.
"""

import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from mockkit_terraform import mock

MODULES = sorted(p.parent for p in (Path(__file__).parent / "modules").glob("*/main.tf"))
SLOW = {
    "laptops",
    "cloud-wan",
}  # the AWS provider sleeps for 4 minutes and more, whatever AWS answers. MOCKKIT_SLOW=1 runs them too

try:
    mock.terraform_program()
    missing = False
except FileNotFoundError:
    missing = True
only = os.environ.get("MOCKKIT_MODULES", "").split()  # for a quick look: MOCKKIT_MODULES="vpn dns"
wanted = [m for m in MODULES if (m.name in only if only else m.name not in SLOW or os.environ.get("MOCKKIT_SLOW"))]


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    """All side by side: most of the time is waiting of the AWS provider."""
    folder = tmp_path_factory.mktemp("modules")
    places, env = {}, {**os.environ, "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE": "1"}
    if "TF_PLUGIN_CACHE_DIR" not in env:  # the AWS provider is large: one download for all
        (folder / "plugins").mkdir()
        env["TF_PLUGIN_CACHE_DIR"] = str(folder / "plugins")
    for m in wanted:  # one after the other: two downloads into one cache disturb each other
        places[m.name] = shutil.copytree(m, folder / m.name, ignore=shutil.ignore_patterns(".terraform*", "*.zip"))
        init = [mock.terraform_program(), "init", "-input=false"]
        done = subprocess.run(init, cwd=places[m.name], capture_output=True, text=True, env=env)
        assert done.returncode == 0, done.stderr

    def run(name):
        command = [sys.executable, "-m", "mockkit_terraform.cli", "test", "-no-color"]
        try:
            done = subprocess.run(command, cwd=places[name], capture_output=True, text=True, timeout=1500)
        except subprocess.TimeoutExpired as e:
            return 1, f"did not end: {e.stdout}"
        return done.returncode, done.stdout + done.stderr

    with ThreadPoolExecutor(int(os.environ.get("MOCKKIT_LANES", "6"))) as pool:
        return dict(zip(places, pool.map(run, places), strict=True))


@pytest.mark.skipif(missing, reason="terraform is not installed")
@pytest.mark.parametrize("name", [m.name for m in wanted])
def test_created_changed_and_deleted(results, name):
    code, text = results[name]
    assert code == 0, text[-3000:]
    assert re.search(r"Success! [12] passed, 0 failed", text), text[-3000:]


def test_a_missing_operation_says_so_at_once():
    """An error of the server would be repeated for minutes."""
    from botocore.config import Config
    from botocore.exceptions import ClientError

    with mock.AwsMock() as aws:
        import boto3

        login = {"aws_access_key_id": "fake", "aws_secret_access_key": "fake", "region_name": "us-east-1"}
        once = Config(retries={"total_max_attempts": 1})
        for service, operation, asked in (
            ("outposts", "list_sites", {}),
            ("directconnect", "create_interconnect", {"interconnectName": "a", "bandwidth": "1Gbps", "location": "x"}),
            ("ec2", "create_local_gateway_route_table", {"LocalGatewayId": "lgw-1"}),
        ):
            client = boto3.client(service, endpoint_url=aws.url, config=once, **login)
            with pytest.raises(ClientError) as e:
                getattr(client, operation)(**asked)
            answer = e.value.response
            assert (
                answer["Error"]["Code"] == "NotInMockkitTerraform"
                and answer["ResponseMetadata"]["HTTPStatusCode"] == 400
            )


def test_a_deleted_vpn_network_is_gone_for_terraform():
    """The provider waits 4 minutes, asks again, and knows one code for "it is gone". The module laptops shows it too, but takes
    16 minutes, so it does not run every time."""
    from botocore.exceptions import ClientError

    with mock.AwsMock() as aws:
        ec2 = aws.client("ec2")
        certificate = aws.client("acm").request_certificate(DomainName="vpn.example.com")["CertificateArn"]
        door = ec2.create_client_vpn_endpoint(
            ClientCidrBlock="10.200.0.0/22",
            ServerCertificateArn=certificate,
            AuthenticationOptions=[
                {
                    "Type": "certificate-authentication",
                    "MutualAuthentication": {"ClientRootCertificateChainArn": certificate},
                }
            ],
            ConnectionLogOptions={"Enabled": False},
        )["ClientVpnEndpointId"]
        subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
        net = ec2.associate_client_vpn_target_network(ClientVpnEndpointId=door, SubnetId=subnet)["AssociationId"]
        ec2.disassociate_client_vpn_target_network(ClientVpnEndpointId=door, AssociationId=net)
        with pytest.raises(ClientError) as e:
            for _ in range(60):
                ec2.describe_client_vpn_target_networks(ClientVpnEndpointId=door, AssociationIds=[net])
                time.sleep(0.5)
        assert e.value.response["Error"]["Code"] == "InvalidClientVpnAssociationIdNotFound"
