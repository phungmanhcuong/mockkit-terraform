"""mockkit-terraform test | run | serve | provider"""

from __future__ import annotations

import argparse
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

from .mock import PROVIDER, AwsMock, terraform_program
from .rights import NotReadable, summary

USAGE = """mockkit-terraform test [--fast] [--region R] [--runner-policy FILE] [options of terraform test]
mockkit-terraform run [--region R] [--runner-policy FILE] -- <any command>
mockkit-terraform serve [--region R] [--port P] [--runner-policy FILE]
mockkit-terraform provider

--runner-policy FILE    may the role of the pipeline do all this? Its policy; more than once for more policies
--runner-boundary FILE  a permissions boundary or a rule of the organization, which must allow it too"""


def count_runs(folder: Path, args: list[str]) -> int:
    """How many run blocks terraform will start."""
    only = [a.split("=", 1)[1] for a in args if re.match(r"--?filter=", a)]
    files = [folder / f for f in only] or [*folder.glob("*.tftest.hcl"), *folder.glob("tests/*.tftest.hcl")]
    return sum(len(re.findall(r'^run\s+"', f.read_text(), re.M)) for f in files if f.exists())


def end(p: subprocess.Popen[str]) -> None:
    """Terraform and its providers: a provider that is left alone would run on, and keep the output open."""
    table = subprocess.run(["ps", "-axo", "pid=,ppid="], capture_output=True, text=True).stdout
    children = [int(pid) for pid, parent in (line.split() for line in table.splitlines()) if int(parent) == p.pid]
    p.kill()
    for pid in children:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    p.wait()


def fast(command: list[str], env: dict[str, str], runs: int) -> int:
    """Passes the output on, and stops when every run has a result. Terraform would then delete everything one by one,
    which can take minutes; the mock is thrown away as a whole."""
    p = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    done = failed = 0
    assert p.stdout is not None
    for line in p.stdout:
        print(line, end="", flush=True)
        result = re.search(r'^\s+run ".*"\.\.\. (?:\x1b\[\d+m)*(pass|fail|skip)', line)
        if result:
            done, failed = done + 1, failed + (result[1] != "pass")
        if done and done == runs and not failed:  # after a failure Terraform still has to say why
            end(p)
            print(f"\n{done} passed. The mock is thrown away, so nothing has to be deleted.")
            return 0
    return p.wait()


def account(options: argparse.Namespace, port: int = 0) -> AwsMock:
    return AwsMock(options.region, port, options.runner_policy, options.runner_boundary)


def report(options: argparse.Namespace, aws: AwsMock, deleted: bool = True) -> None:
    if options.runner_policy:
        print("\n" + summary(aws.rights(), deleted), flush=True)


def main(argv: list[str] | None = None) -> int:
    try:
        return start(argv)
    except NotReadable as e:
        print(f"mockkit-terraform: {e}", file=sys.stderr)
        return 2


def start(argv: list[str] | None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help"):
        print(USAGE)
        return 0 if args else 2
    word, rest = args[0], args[1:]
    if word == "provider":
        print(PROVIDER, end="")
        return 0
    parser = argparse.ArgumentParser(prog=f"mockkit-terraform {word}", usage=USAGE, allow_abbrev=False)
    parser.add_argument("--region", default="us-east-1")
    for option in ("--runner-policy", "--runner-boundary"):
        parser.add_argument(option, action="append", metavar="FILE")
    if word == "test":
        parser.add_argument("--fast", action="store_true")
        known, more = parser.parse_known_args(rest)
        runs = count_runs(Path(), more)
        with account(known) as aws:
            command = [terraform_program(), "test", *more]
            quick = known.fast and runs
            code = fast(command, aws.env, runs) if quick else subprocess.call(command, env=aws.env)
            report(known, aws, deleted=not quick or bool(code))
            return code
    if word == "run":
        mine = rest[: rest.index("--")] if "--" in rest else []
        command = rest[len(mine) + ("--" in rest) :]
        if not command:
            print(USAGE)
            return 2
        o = parser.parse_args(mine)
        with account(o) as aws:
            code = subprocess.call(command, env=aws.env)
            report(o, aws)
            return code
    if word == "serve":
        parser.add_argument("--port", type=int, default=5000)
        o = parser.parse_args(rest)
        with account(o, o.port) as aws:
            print(
                f"export AWS_ENDPOINT_URL={aws.url} AWS_REGION={o.region} "
                "AWS_ACCESS_KEY_ID=fake AWS_SECRET_ACCESS_KEY=fake",
                flush=True,
            )
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
            try:
                signal.pause()
            except KeyboardInterrupt:
                report(o, aws)
        return 0
    print(USAGE)
    return 2


if __name__ == "__main__":
    sys.exit(main())
