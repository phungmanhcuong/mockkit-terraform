"""Starts and stops the mock, and gives programs an environment in which they can only reach the mock."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import TracebackType
from typing import Any

ACCOUNT = "111122223333"  # the example number of the AWS documentation
PROVIDER = """provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  s3_use_path_style           = true
  skip_credentials_validation = true
  skip_metadata_api_check     = true
}
"""


def terraform_program() -> str:
    """terraform or tofu, or what MOCKKIT_TERRAFORM_BIN says."""
    wanted = os.environ.get("MOCKKIT_TERRAFORM_BIN")
    found = wanted or shutil.which("terraform") or shutil.which("tofu")
    if not found:
        raise FileNotFoundError("terraform was not found. Install it, or set MOCKKIT_TERRAFORM_BIN to its path.")
    return found


class AwsMock:
    """An empty AWS account on this computer. It is gone when it stops."""

    def __init__(
        self, region: str = "us-east-1", port: int = 0, runner_policy: Any = None, runner_boundary: Any = None
    ) -> None:
        """runner_policy, runner_boundary: files or policies, one or a list. They limit everything but client()."""
        from .rights import NotReadable, as_own_account, document

        self.region, self.port = region, port
        self._process: subprocess.Popen[bytes] | None = None
        self._log: Any = None
        several = lambda x: [] if x is None else [document(d) for d in (x if isinstance(x, (list, tuple)) else [x])]
        first = several(runner_policy)
        both = as_own_account([*first, *several(runner_boundary)])
        self._policies, self._boundaries = both[: len(first)], both[len(first) :]
        if self._boundaries and not self._policies:
            raise NotReadable("a boundary alone allows nothing: give the policy of the runner too")
        self._report: Any = None

    def start(self) -> AwsMock:
        if not self.port:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                self.port = s.getsockname()[1]
        self._log = tempfile.TemporaryFile("w+")
        env = {k: v for k, v in os.environ.items() if k != "MOCKKIT_TERRAFORM_RUNNER"}
        if self._policies:
            self._report = tempfile.NamedTemporaryFile("r", suffix=".jsonl")
            runner = {"policies": self._policies, "boundaries": self._boundaries, "report": self._report.name}
            env["MOCKKIT_TERRAFORM_RUNNER"] = json.dumps(runner)
        self._process = subprocess.Popen(
            [sys.executable, "-m", "mockkit_terraform.server", "-H", "127.0.0.1", "-p", str(self.port)],
            stdout=self._log,
            stderr=subprocess.STDOUT,
            env={**env, "MOTO_ACCOUNT_ID": ACCOUNT},
        )
        for _ in range(600):
            if self._process.poll() is not None:
                raise RuntimeError("the mock did not start:\n" + self.log()[-2000:])
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return self
            except OSError:
                time.sleep(0.05)
        self.stop()
        raise RuntimeError(f"the mock did not answer on port {self.port}")

    def stop(self) -> None:
        if self._process and self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()

    def __enter__(self) -> AwsMock:
        return self.start()

    def __exit__(self, kind: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None) -> None:
        self.stop()

    def log(self) -> str:
        """What the mock wrote, for example the error of a rule."""
        self._log.seek(0)
        return str(self._log.read())

    def rights(self) -> list[list[str | None]]:
        """What the runner asked for, in order: result, operation, action, resource."""
        if not self._report:
            return []
        self._report.seek(0)
        return [json.loads(line) for line in self._report]

    @property
    def url(self) -> str:
        return f"http://localhost:{self.port}"

    @property
    def env(self) -> dict[str, str]:
        """For programs that must use the mock: your own AWS login and settings are taken away."""
        clean = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
        return {
            **clean,
            "AWS_ENDPOINT_URL": self.url,
            "AWS_ACCESS_KEY_ID": "fake",
            "AWS_SECRET_ACCESS_KEY": "fake",
            "AWS_REGION": self.region,
            "AWS_DEFAULT_REGION": self.region,
            "AWS_CONFIG_FILE": os.devnull,
            "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_PAGER": "",
            "CHECKPOINT_DISABLE": "1",
            # Python probes that Terraform starts find boto3
            "PATH": os.pathsep.join([str(Path(sys.executable).parent), clean.get("PATH", "")]),
        }

    def client(self, service: str, region: str | None = None) -> Any:
        """A boto3 client for the mock. It may do everything, also when there is a runner_policy."""
        import boto3

        from .rights import ADMIN

        return boto3.client(
            service,
            endpoint_url=self.url,
            region_name=region or self.region,
            aws_access_key_id=ADMIN if self._policies else "fake",
            aws_secret_access_key="fake",
        )

    def terraform(self, folder: str | Path, *args: str) -> subprocess.CompletedProcess[str]:
        """One Terraform command in a folder, against the mock."""
        return subprocess.run(
            [terraform_program(), *args],
            cwd=folder,
            env={**self.env, "TF_IN_AUTOMATION": "1"},
            text=True,
            capture_output=True,
        )

    def apply(self, folder: str | Path, **variables: Any) -> dict[str, Any]:
        """Applies a module and returns its outputs. The folder needs a provider block for the mock, see PROVIDER."""
        values = [f"-var={k}={v if isinstance(v, str) else json.dumps(v)}" for k, v in variables.items()]
        steps = [
            ["init", "-input=false", "-no-color"],
            ["apply", "-auto-approve", "-input=false", "-no-color", *values],
        ]
        for step in steps:
            done = self.terraform(folder, *step)
            if done.returncode:
                raise TerraformFailed(done.stdout + done.stderr)
        out = json.loads(self.terraform(folder, "output", "-json").stdout)
        return {k: v["value"] for k, v in out.items()}


class TerraformFailed(Exception):
    """Terraform refused something, or the mock did as AWS would. The text is Terraform's own."""
