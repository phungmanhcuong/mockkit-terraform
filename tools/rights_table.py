"""Writes src/mockkit_terraform/data/rights.json: which permissions each operation of AWS needs, and on what.

    uv run python tools/rights_table.py       some seconds, no AWS login

The source is what AWS publishes for programs: https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html
"""

import csv
import json
import pkgutil
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from importlib import import_module
from pathlib import Path

from mockkit_terraform import layer, rules

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "src/mockkit_terraform/data/rights.json"
LIST = "https://servicereference.us-east-1.amazonaws.com/v1/service-list.json"
PREFIX = {"apigatewayv2": "apigateway", "elbv2": "elasticloadbalancing", "stepfunctions": "states", "s3control": "s3"}
# The action has another name than the operation, and AWS lists more than one
FIRST = {
    ("cloudfront", "CreateDistributionWithTags"): "cloudfront:CreateDistribution",
    ("s3", "CompleteMultipartUpload"): "s3:PutObject",
    ("s3", "CopyObject"): "s3:PutObject",
    ("s3", "CreateMultipartUpload"): "s3:PutObject",
    ("s3", "DeleteBucketLifecycleConfiguration"): "s3:PutLifecycleConfiguration",
    ("s3", "DeleteObjects"): "s3:DeleteObject",
    ("s3", "GetBucketLifecycleConfiguration"): "s3:GetLifecycleConfiguration",
    ("s3", "HeadObject"): "s3:GetObject",
    ("s3", "ListObjects"): "s3:ListBucket",
    ("s3", "ListObjectsV2"): "s3:ListBucket",
    ("s3", "PutBucketLifecycleConfiguration"): "s3:PutLifecycleConfiguration",
    ("s3", "PutBucketNotification"): "s3:PutBucketNotification",  # AWS lists none
    ("s3", "PutBucketReplication"): "s3:PutReplicationConfiguration",
    ("s3", "UploadPart"): "s3:PutObject",
}


def read(url):
    with urllib.request.urlopen(url, timeout=30) as f:
        return json.load(f)


def service(name, page):
    """{"operations": {name: [first action, other actions]}, "actions": {name: [kinds of resources]}, "resources": {kind: [ARNs]}}"""
    prefix = PREFIX.get(name, name)
    out = {"operations": {}, "actions": {}, "resources": {}}
    for o in page.get("Operations", []):
        found = {f"{a['Service']}:{a['Name']}": a.get("Context", {}) for a in o.get("AuthorizedActions", [])}
        same = f"{prefix}:{o['Name']}"
        first = FIRST.get((name, o["Name"])) or (
            same if same in found else next(iter(found)) if len(found) == 1 else None
        )
        others = {a: c.get("iam:PassedToService", []) for a, c in sorted(found.items()) if a != first}
        out["operations"][o["Name"]] = [first, others]
    used = {a.split(":")[1] for first, others in out["operations"].values() for a in [first, *others] if a}
    kinds = {a["Name"]: [r["Name"] for r in a.get("Resources", [])] for a in page["Actions"]}
    out["actions"] = {a: k for a, k in kinds.items() if a in used}
    needed = {k for v in out["actions"].values() for k in v}
    out["resources"] = {r["Name"]: r["ARNFormats"] for r in page["Resources"] if r["Name"] in needed}
    return out


def main():
    with (ROOT / "docs/data/operations.csv").open() as f:
        names = {r["service"] for r in csv.DictReader(f)}
    for module in pkgutil.iter_modules(rules.__path__):  # and services that no recording asks for
        import_module(f"{rules.__name__}.{module.name}")
    names = sorted(names | {service for kind in (layer.BEFORE, layer.AFTER, layer.INSTEAD) for service, _ in kind})
    pages = {p["service"]: p["url"] for p in read(LIST)}
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda n: read(pages[PREFIX.get(n, n)]), names))
    table = {n: service(n, page) for n, page in zip(names, got, strict=True)}
    TARGET.parent.mkdir(exist_ok=True)
    # one line for each entry, so that a change of AWS can be read in a diff
    text = json.dumps(table, indent=1, sort_keys=True)
    TARGET.write_text(re.sub(r"\n {4,}|\n {3}(?=[\]}])", " ", text) + "\n")
    unclear = [f"{n}:{o}" for n, t in table.items() for o, v in t["operations"].items() if not v[0]]
    print(
        f"{sum(len(t['operations']) for t in table.values())} operations, {len(unclear)} without a clear first action"
    )
    print(" ".join(unclear))


if __name__ == "__main__":
    main()
