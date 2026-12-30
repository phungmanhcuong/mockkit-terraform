"""Things of EC2 that this package keeps by itself: they get an ID and tags, become ready, can be found, and go."""

import re

from .layer import Ready, Refuse, after, before, now
from .people import fits
from .shelves import SHELVES, deepcopy, ec2_id, page, pick, shelf, since

WAIT, SEEN = 2, 5  # seconds until something is ready, and that a deleted thing can still be seen
ALL = {}  # prefix of the ID: its kind


def camel(name):
    return "".join(w[:1].upper() + w[1:] for w in re.split(r"[-_.]", name))


def find_all(data, field):
    """Every value under this name, however deep."""
    if isinstance(data, dict):
        here = [data[field]] if field in data else []
        return here + [x for v in data.values() for x in find_all(v, field)]
    return [x for v in data for x in find_all(v, field)] if isinstance(data, list) else []


def flat(values):
    return [
        str(x).lower() if isinstance(x, bool) else str(x) for v in values for x in (v if isinstance(v, list) else [v])
    ]


def matches(data, filters):
    """The filters of EC2: names like vpc-id, tag:Name or tag-key; one of the values has to fit."""
    for f in filters or []:
        name, wanted = f["Name"], f.get("Values") or []
        tags = {t["Key"]: t.get("Value", "") for t in data.get("Tags") or []}
        if name.startswith("tag:"):
            have = [tags[name[4:]]] if name[4:] in tags else []
        elif name == "tag-key":
            have = list(tags)
        else:
            parts = name.split(".")
            have = []
            for i in range(len(parts)):  # association.vpc-id: the last words are the name of the field
                have = have or flat(find_all(data, camel("-".join(parts[i:]))))
        if not any(fits(wanted, h) for h in have):
            return False
    return True


def tags_asked(call, kind=None):
    """The tags of a request that makes something."""
    specs = call.params.get("TagSpecifications") or call.params.get("TagSpecification") or []
    return [t for s in specs if kind in (None, s.get("ResourceType")) for t in deepcopy(s.get("Tags") or [])]


class Kind:
    """One kind of thing. id: the field of its ID. missing: (code, words with {}) when there is no such thing."""

    def __init__(
        self, prefix, id_, missing, state="State", words=("pending", "available", "deleting", "deleted"), **more
    ):
        self.prefix, self.id, self.missing, self.state, self.words = prefix, id_, missing, state, words
        self.wait, self.seen = more.get("wait", WAIT), more.get("seen", SEEN)
        self.wrap = more.get("wrap", lambda word: word)  # some states are {"Code": word}
        ALL[prefix] = self

    def shelf(self, call):
        things = shelf(call, "thing " + self.prefix)
        for k in [k for k, x in things.items() if x["gone"] and since(x["gone"]) > self.wait + self.seen]:
            del things[k]
        return things

    def make(self, call, tag_kind=None, **data):
        id_ = data.pop("id", None) or ec2_id(self.prefix)
        x = {"id": id_, "born": now(), "gone": None, "tags": tags_asked(call, tag_kind), "data": data}
        x["type"] = tag_kind
        self.shelf(call)[id_] = x
        return x

    def word(self, x):
        start, ready, going, away = self.words
        if x["gone"]:
            return away if since(x["gone"]) > self.wait else going
        return x.get("ready", ready) if since(x["born"]) > self.wait else start

    def view(self, x, tags=True):
        out = {self.id: x["id"], **{k: v for k, v in deepcopy(x["data"]).items() if v is not None}}
        if self.state:
            out[self.state] = self.wrap(self.word(x))
        if tags:
            out["Tags"] = deepcopy(x["tags"])
        return out

    def get(self, call, id_, alive=False):
        x = self.shelf(call).get(id_)
        if x is None or alive and x["gone"]:
            raise Refuse(self.missing[0], self.missing[1].format(id_))
        return x

    def drop(self, call, id_):
        x = self.get(call, id_, alive=True)
        x["gone"] = now()
        return x

    def all(self, call, ids=None, view=None):
        """What a Describe request asks for."""
        for i in ids or []:
            self.get(call, i)
        found = [x for x in self.shelf(call).values() if not ids or x["id"] in ids]
        return [d for d in map(view or self.view, found) if matches(d, call.params.get("Filters"))]

    def answer(self, call, field, ids=None, view=None):
        part, more = page(call, self.all(call, ids, view), "MaxResults")
        return {field: part, **more}


def with_token(call, answer):
    return {**answer, **pick(call.params, "ClientToken")}


def everywhere(id_):
    """The thing with this ID, in any region."""
    return next((s[id_] for s in list(SHELVES.values()) if isinstance(s.get(id_), dict) and "tags" in s[id_]), None)


@after("ec2", "DescribeTags")
def all_tags(call):
    if call.answer.get("NextToken"):
        return
    for (service, region, kind), things in list(SHELVES.items()):
        if (service, region) != ("ec2", call.region) or not kind.startswith("thing "):
            continue
        for x in things.values():
            if x["gone"] or not x.get("type"):
                continue
            tags = [{**t, "ResourceId": x["id"], "ResourceType": x["type"]} for t in x["tags"]]
            call.answer["Tags"] += [t for t in tags if matches(t, call.params.get("Filters"))]


@before("ec2", "CreateTags", "DeleteTags")
def tags_of_things(call):
    """moto does not know these things, so it could not tag them."""
    p, rest = call.params, []
    for id_ in p["Resources"]:
        x = everywhere(id_)
        if x is None or id_.rsplit("-", 1)[0] not in ALL:
            rest.append(id_)
            continue
        new = p.get("Tags") or []
        if call.operation == "CreateTags":
            names = {t["Key"] for t in new}
            x["tags"] = [t for t in x["tags"] if t["Key"] not in names] + [{"Value": "", **t} for t in new]
        else:
            names = {t["Key"]: t.get("Value") for t in new}
            x["tags"] = [
                t for t in x["tags"] if new and (t["Key"] not in names or names[t["Key"]] not in (None, t["Value"]))
            ]
    if not rest:
        raise Ready({})
