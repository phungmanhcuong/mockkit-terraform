"""A place for the things of services that moto does not have, or only in part. One shelf for each region and kind."""

import secrets
import uuid
from collections import defaultdict
from copy import deepcopy

from .layer import ACCOUNT, Refuse, now

SHELVES = defaultdict(dict)
GONE_AFTER = 3  # seconds that a deleted thing can still be seen. On AWS often longer


def shelf(call, kind):
    return SHELVES[call.service, call.region, kind]


def uid():
    return str(uuid.uuid4())


def ec2_id(kind):
    return f"{kind}-{secrets.token_hex(9)[:17]}"


def short_id(n=17):
    return secrets.token_hex(n)[:n]


def arn(call, rest, service=None, region=None):
    return f"arn:aws:{service or call.service}:{call.region if region is None else region}:{ACCOUNT}:{rest}"


def since(moment):
    return (now() - moment).total_seconds()


def pick(source, *names):
    """These fields, if they are there."""
    return {n: deepcopy(source[n]) for n in names if source.get(n) is not None}


def tidy(things, field="deleted", after=GONE_AFTER):
    """Takes away what was deleted a while ago."""
    for k in [k for k, x in things.items() if x.get(field) and since(x[field]) > after]:
        del things[k]
    return things


def by_key(tags):
    return sorted(tags, key=lambda t: t.get("Key", t.get("key", "")))


def tagged(old, new):
    """A list of tags with others added."""
    names = {t["Key"] for t in new}
    return [t for t in old if t["Key"] not in names] + deepcopy(new)


def untagged(old, keys):
    return [t for t in old if t["Key"] not in set(keys)]


def page(call, items, size, start="NextToken", end="NextToken"):
    """(the items of this page, what to add to the answer)"""
    at = int(call.params.get(start) or 0)
    size = int(call.params.get(size) or 100)
    more = {end: str(at + size)} if len(items) > at + size else {}
    return items[at : at + size], more


def must(thing, code, message, status=400):
    if thing is None:
        raise Refuse(code, message, status)
    return thing
