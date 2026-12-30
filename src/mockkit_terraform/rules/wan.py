"""Network Manager: a list of offices, devices and the lines between them, and Cloud WAN: one network for all regions.

There are no recordings: a core network costs too much. Everything here is from the documentation (the API, the user
guide, the examples of the AWS CLI). moto has a small part of it, but without the policy, so nothing of moto is used.
Network Manager belongs to no region. Networks, gateways and VPNs of EC2 are looked up in the region of their ARN.
"""

import ipaddress
import json
import random
import re
from functools import wraps
from itertools import chain
from types import SimpleNamespace
from urllib.parse import parse_qs

from moto.core.exceptions import ServiceException

from ..layer import ACCOUNT, LOCKS, Ready, backend, instead, now
from ..shelves import SHELVES, by_key, deepcopy, page, pick, short_id, since, tagged, tidy, untagged
from .connections import LINK, attach, unlink
from .lines import join_core, leave_core, of_ec2

SERVICE = "networkmanager"
SLOW = {"core", "attachment", "peer", "peering"}  # they need 2 seconds, the others 1. On AWS up to 30 minutes
NAMES = {  # kind: (its name in the API, the start of its ID, its word in the ARN)
    "global": ("GlobalNetwork", "global-network", "global-network"),
    "site": ("Site", "site", "site"),
    "link": ("Link", "link", "link"),
    "device": ("Device", "device", "device"),
    "connection": ("Connection", "connection", "connection"),
    "core": ("CoreNetwork", "core-network", "core-network"),
    "attachment": ("Attachment", "attachment", "attachment"),
    "peer": ("ConnectPeer", "connect-peer", "connect-peer"),
    "peering": ("Peering", "peering", "peering"),
}


def asked(call):
    """What was asked, with the names of the API. Parts of it are in the path and in the query."""
    query = parse_qs(call.path.partition("?")[2], keep_blank_values=True)
    out = json.loads(call.body) if call.body[:1] == b"{" else {}
    for name, m in call.model.operation_model(call.operation).input_shape.members.items():
        place, word = m.serialization.get("location"), m.serialization.get("name", name)
        if place == "uri":
            out[name] = call.uri[word]
        elif place == "querystring" and word in query:
            out[name] = query[word] if m.type_name == "list" else query[word][0]
        if name in out and m.type_name == "integer":
            out[name] = int(out[name])
    return out


def on(*operations):
    """The rules here look into EC2 and Direct Connect too, so these have to wait."""

    def add(f):
        @wraps(f)
        def alone(call):
            with LOCKS["directconnect"], LOCKS["ec2"]:
                call._params = asked(call)
                return f(call, call._params)

        return instead(SERVICE, *operations)(alone)

    return add


# --- errors. They say more than a code and a text: the AWS provider reads the reason, too ------------------------------


def refuse(code, text, **more):
    e = ServiceException(code, text)
    for k, v in more.items():
        setattr(e, k, v)
    raise Ready(e)


def invalid(text):
    refuse("ValidationException", text, Reason="Other")


def wrong(field, text):
    refuse(
        "ValidationException",
        "Incorrect input.",
        Reason="FieldValidationFailed",
        Fields=[{"Name": field, "Message": text}],
    )


def missing(id_, kind):
    refuse("ResourceNotFoundException", "Resource not found.", ResourceId=id_, ResourceType=kind)


def exists(id_):
    invalid(f"Resource already exists with ID: {id_}")


# --- things of all kinds ----------------------------------------------------------------------------------------------


def takes(kind):
    return 2 if kind in SLOW else 1


def things(kind):
    return tidy(SHELVES[SERVICE, "", kind], "gone", takes(kind))


def alive(kind, **fields):
    return [x for x in things(kind).values() if not x["gone"] and all(x["data"].get(k) == v for k, v in fields.items())]


def make(kind, tags=None, id_=None, **data):
    id_ = id_ or f"{NAMES[kind][1]}-0{short_id(16)}"
    x = {"id": id_, "kind": kind, "born": now(), "changed": None, "gone": None, "tags": by_key(deepcopy(tags or []))}
    x["data"] = {k: v for k, v in data.items() if v not in (None, "", {})}
    things(kind)[id_] = x
    return x


def find(kind, id_, alive_=True):
    x = things(kind).get(id_)
    if x is None or alive_ and x["gone"]:
        missing(id_, NAMES[kind][2])
    return x


def stage(x, start="PENDING"):
    if x["gone"]:
        return "DELETING"
    if since(x["born"]) < takes(x["kind"]):
        return start
    return "UPDATING" if x["changed"] and since(x["changed"]) < takes(x["kind"]) else "AVAILABLE"


def arn_of(x):
    word = NAMES[x["kind"]][2]
    middle = f"{x['data']['GlobalNetworkId']}/" if x["kind"] in ("site", "link", "device", "connection") else ""
    return f"arn:aws:networkmanager::{ACCOUNT}:{word}/{middle}{x['id']}"


def show(x, start="PENDING"):
    word = NAMES[x["kind"]][0]
    return {
        word + "Id": x["id"],
        word + "Arn": arn_of(x),
        **deepcopy(x["data"]),
        "CreatedAt": x["born"],
        "State": stage(x, start),
        "Tags": deepcopy(x["tags"]),
    }


def update(x, p, *names):
    """An empty text takes a value away."""
    for k in names:
        if p.get(k) is not None:
            x["data"][k] = deepcopy(p[k])
            if x["data"][k] in ("", {}):
                del x["data"][k]
    x["changed"] = now()


def listed(call, field, items):
    part, more = page(call, items, "MaxResults")
    return {field: part, **more}


def in_ec2(arn, kind):
    """(a call to EC2 in its region, the thing with this ARN)"""
    m = re.fullmatch(r"arn:aws[\w-]*:ec2:([\w-]+):(\d{12}):([\w-]+)/([\w-]+)", arn or "")
    ec2, x = of_ec2(m[4]) if m and m[3] == kind else (None, None)
    if x is None or ec2.region != m[1]:
        missing(arn, kind)
    return ec2, x


# --- global networks --------------------------------------------------------------------------------------------------


def world(p):
    id_ = p["GlobalNetworkId"]
    x = things("global").get(id_)
    if x is None or x["gone"]:
        wrong("globalNetworkId", "Global network not found.")
    return id_


@on("CreateGlobalNetwork")
def create_global(call, p):
    return {"GlobalNetwork": show(make("global", p.get("Tags"), Description=p.get("Description")))}


@on("DescribeGlobalNetworks")
def describe_globals(call, p):
    ids = p.get("GlobalNetworkIds")
    return listed(call, "GlobalNetworks", [show(x) for x in things("global").values() if not ids or x["id"] in ids])


@on("UpdateGlobalNetwork")
def update_global(call, p):
    x = find("global", p["GlobalNetworkId"])
    update(x, p, "Description")
    return {"GlobalNetwork": show(x)}


@on("DeleteGlobalNetwork")
def delete_global(call, p):
    x = find("global", p["GlobalNetworkId"])
    if any(alive(k, GlobalNetworkId=x["id"]) for k in ("device", "site", "link")):
        invalid(f"Global network {x['id']} cannot be deleted due to existing devices, sites, or links.")
    if any(alive(k, GlobalNetworkId=x["id"]) for k in ("core", "registration")):
        # words not checked
        invalid(f"Global network {x['id']} cannot be deleted due to existing core networks or transit gateways.")
    x["gone"] = now()
    return {"GlobalNetwork": show(x)}


# --- sites, links, devices and connections ----------------------------------------------------------------------------


def related(kind, id_, gn):
    """Another thing of the same global network."""
    x = find(kind, id_)
    if x["data"]["GlobalNetworkId"] != gn:
        missing(id_, kind)
    return x


def linked(gn, device, link):
    """A link that is named together with a device has to belong to it."""
    related("device", device, gn)
    if link:
        related("link", link, gn)
        if not alive("of link", GlobalNetworkId=gn, DeviceId=device, LinkId=link):
            invalid(f"Link {link} is not associated with device {device}.")  # words not checked


def users(x):
    """What still needs this thing."""
    kind, id_ = x["kind"], x["id"]
    if kind == "site":
        return alive("link", SiteId=id_) + alive("device", SiteId=id_)
    if kind == "connection":
        return []
    field = {"device": "DeviceId", "link": "LinkId"}[kind]
    found = [y for k in ("of link", "of office", "of peer", "of core peer") for y in alive(k, **{field: id_})]
    return found + alive("connection", **{field: id_}) + alive("connection", **{"Connected" + field: id_})


def family(kind, *fields):
    word = NAMES[kind][0]

    def check(gn, data):
        if data.get("SiteId"):
            related("site", data["SiteId"], gn)
        if kind == "connection":
            linked(gn, data["DeviceId"], data.get("LinkId"))
            linked(gn, data["ConnectedDeviceId"], data.get("ConnectedLinkId"))

    @on("Create" + word)
    def create(call, p):
        gn = world(p)
        check(gn, p)
        return {word: show(make(kind, p.get("Tags"), GlobalNetworkId=gn, **pick(p, *fields)))}

    @on(f"Get{word}s")
    def get(call, p):
        gn, ids, found = world(p), p.get(word + "Ids"), []
        for x in things(kind).values():
            d = x["data"]
            if d["GlobalNetworkId"] != gn or ids and x["id"] not in ids:
                continue
            if p.get("DeviceId") and p["DeviceId"] not in (d["DeviceId"], d["ConnectedDeviceId"]):
                continue
            if all(p.get(k) in (None, d.get(k)) for k in ("SiteId", "Type", "Provider")):
                found.append(show(x))
        return listed(call, word + "s", found)

    @on("Update" + word)
    def change(call, p):
        x = related(kind, p[word + "Id"], world(p))
        check(p["GlobalNetworkId"], {**x["data"], **p})
        update(x, p, *fields)
        return {word: show(x)}

    @on("Delete" + word)
    def delete(call, p):
        x = related(kind, p[word + "Id"], world(p))
        if users(x):
            invalid(f"{word} {x['id']} cannot be deleted due to existing association.")  # first words not checked
        x["gone"] = now()
        return {word: show(x)}


family("site", "Description", "Location")
family("link", "Description", "Type", "Bandwidth", "Provider", "SiteId")
family("device", "AWSLocation", "Description", "Type", "Vendor", "Model", "SerialNumber", "Location", "SiteId")
family("connection", "DeviceId", "ConnectedDeviceId", "LinkId", "ConnectedLinkId", "Description")


# --- what belongs to a device -----------------------------------------------------------------------------------------


def member(x, field="State"):
    return {**x["data"], field: stage(x)}


@on("AssociateLink")
def link_device(call, p):
    gn, key = world(p), f"{p['DeviceId']} {p['LinkId']}"
    device, link = related("device", p["DeviceId"], gn), related("link", p["LinkId"], gn)
    if device["data"].get("SiteId") != link["data"]["SiteId"]:
        invalid("The device and the link must be in the same site.")  # words not checked
    if key in things("of link") and not things("of link")[key]["gone"]:
        invalid(f"Link {p['LinkId']} is already associated with device {p['DeviceId']}.")  # words not checked
    x = make("of link", id_=key, **pick(p, "GlobalNetworkId", "DeviceId", "LinkId"))
    return {"LinkAssociation": member(x, "LinkAssociationState")}


@on("GetLinkAssociations")
def device_links(call, p):
    found = [
        member(x, "LinkAssociationState")
        for x in things("of link").values()
        if x["data"]["GlobalNetworkId"] == world(p)
        if all(p.get(k) in (None, x["data"][k]) for k in ("DeviceId", "LinkId"))
    ]
    return listed(call, "LinkAssociations", found)


@on("DisassociateLink")
def unlink_device(call, p):
    found = alive("of link", GlobalNetworkId=world(p), DeviceId=p["DeviceId"], LinkId=p["LinkId"])
    if not found:
        missing(p["LinkId"], "link-association")
    both = {"DeviceId": p["DeviceId"], "LinkId": p["LinkId"]}
    if any(alive(k, **both) for k in ("of office", "of peer", "of core peer", "connection")):
        invalid("The link association cannot be deleted because it is in use.")  # words not checked
    found[0]["gone"] = now()
    return {"LinkAssociation": member(found[0], "LinkAssociationState")}


def registered(gn, gate):
    return any(x["data"]["TransitGatewayArn"].endswith("/" + gate) for x in alive("registration", GlobalNetworkId=gn))


def office(gn, arn):
    """An office is known when one of its VPNs ends at a transit gateway or core network of this global network."""
    _, x = in_ec2(arn, "customer-gateway")
    cores = {arn_of(c) for c in alive("core", GlobalNetworkId=gn)}
    lines = [s for (service, _, k), s in list(SHELVES.items()) if service == "ec2" and k == "thing vpn"]
    for d in (v["data"] for s in lines for v in s.values() if not v["gone"]):
        near = registered(gn, d.get("TransitGatewayId") or "-") or d.get("CoreNetworkArn") in cores
        if d["CustomerGatewayId"] == x["id"] and near:
            return
    missing(arn, "customer-gateway")


def gate_peer(gn, arn):
    ec2, x = in_ec2(arn, "transit-gateway-connect-peer")
    link = LINK.shelf(ec2).get(x["data"]["TransitGatewayAttachmentId"])
    if link is None or not registered(gn, link["data"]["TransitGatewayId"]):
        missing(arn, "transit-gateway-connect-peer")


def core_peer(gn, id_):
    x = find("peer", id_)
    if find("core", x["data"]["CoreNetworkId"])["data"]["GlobalNetworkId"] != gn:
        missing(id_, "connect-peer")


def membership(kind, word, field, check):
    many = f"{word}Associations"

    @on("Associate" + word)
    def add(call, p):
        gn, key = world(p), p[field]
        check(gn, key)
        linked(gn, p["DeviceId"], p.get("LinkId"))
        if key in things(kind) and not things(kind)[key]["gone"]:
            invalid(f"{key} is already associated with a device.")  # words not checked
        return {many[:-1]: member(make(kind, id_=key, **pick(p, field, "GlobalNetworkId", "DeviceId", "LinkId")))}

    @on("Get" + many)
    def get(call, p):
        gn, ids = world(p), p.get(field + "s")
        found = [x for x in things(kind).values() if x["data"]["GlobalNetworkId"] == gn and (not ids or x["id"] in ids)]
        return listed(call, many, [member(x) for x in found])

    @on("Disassociate" + word)
    def remove(call, p):
        found = alive(kind, GlobalNetworkId=world(p), **{field: p[field]})
        if not found:
            missing(p[field], NAMES["peer"][2] if kind == "of core peer" else p[field].split(":")[-1].split("/")[0])
        found[0]["gone"] = now()
        return {many[:-1]: member(found[0])}


membership("of office", "CustomerGateway", "CustomerGatewayArn", office)
membership("of peer", "TransitGatewayConnectPeer", "TransitGatewayConnectPeerArn", gate_peer)
membership("of core peer", "ConnectPeer", "ConnectPeerId", core_peer)


def registration(x):
    return {**x["data"], "State": {"Code": stage(x)}}


@on("RegisterTransitGateway")
def register(call, p):
    gn, arn = world(p), p["TransitGatewayArn"]
    in_ec2(arn, "transit-gateway")
    if arn in things("registration") and not things("registration")[arn]["gone"]:
        invalid(f"Transit gateway {arn} is already registered.")  # words not checked
    x = make("registration", id_=arn, GlobalNetworkId=gn, TransitGatewayArn=arn)
    return {"TransitGatewayRegistration": registration(x)}


@on("GetTransitGatewayRegistrations")
def registrations(call, p):
    gn, arns = world(p), p.get("TransitGatewayArns")
    found = [
        registration(x)
        for x in things("registration").values()
        if x["data"]["GlobalNetworkId"] == gn and (not arns or x["id"] in arns)
    ]
    return listed(call, "TransitGatewayRegistrations", found)


@on("DeregisterTransitGateway")
def deregister(call, p):
    found = alive("registration", GlobalNetworkId=world(p), TransitGatewayArn=p["TransitGatewayArn"])
    if not found:
        missing(p["TransitGatewayArn"], "transit-gateway")
    found[0]["gone"] = now()
    return {"TransitGatewayRegistration": registration(found[0])}


# --- the policy of a core network -------------------------------------------------------------------------------------


def yes(value):
    return str(value).lower() == "true"


def mistakes(doc):
    """What is wrong with a policy: (code, text, path). The codes and texts are not checked."""
    config, out = doc.get("core-network-configuration") or {}, []
    say = lambda path, text: out.append({"ErrorCode": "INVALID_POLICY", "Message": text, "Path": path})
    if doc.get("version") not in ("2021.12", "2025.11", "2026.10"):
        say("$.version", "The version is not supported.")
    places = [e.get("location") for e in config.get("edge-locations") or []]
    if not all(places or [None]) or len(set(places)) != len(places):
        say(
            "$.core-network-configuration.edge-locations", "At least one edge location is required, and each only once."
        )
    ranges = config.get("asn-ranges") or []
    if not ranges:
        say("$.core-network-configuration.asn-ranges", "At least one ASN range is required.")
    for r in ranges:
        ends = re.fullmatch(r"(\d+)(?:-(\d+))?", str(r))
        low, high = (int(ends[1]), int(ends[2] or ends[1])) if ends else (0, 0)
        if not (64512 <= low <= high <= 65534 or 4200000000 <= low <= high <= 4294967294):
            say("$.core-network-configuration.asn-ranges", f"The ASN range {r} is not valid.")
    for c in config.get("inside-cidr-blocks") or []:
        try:
            net = ipaddress.ip_network(c)
            small = net.prefixlen > (24 if net.version == 4 else 64)
        except ValueError:
            small = True
        if small:
            say("$.core-network-configuration.inside-cidr-blocks", f"The CIDR block {c} is not valid.")
    names = [s.get("name") for s in doc.get("segments") or []]
    groups = [g.get("name") for g in doc.get("network-function-groups") or []]
    if not names or len(set(names)) != len(names):
        say("$.segments", "At least one segment is required, and each name only once.")
    for n in names:
        if not re.fullmatch(r"[A-Za-z0-9]{1,256}", n or ""):
            say("$.segments", f"The segment name {n} is not valid.")
    for s in doc.get("segments") or []:
        if set(s.get("edge-locations") or []) - set(places):
            say("$.segments", f"Segment {s.get('name')} uses an edge location that is not defined.")
    for a in doc.get("segment-actions") or []:
        if a.get("segment") not in names:
            say("$.segment-actions", f"The segment {a.get('segment')} is not defined.")
    numbers = [r.get("rule-number") for r in doc.get("attachment-policies") or []]
    if len(set(numbers)) != len(numbers):
        say("$.attachment-policies", "Each rule number can be used only once.")
    for r in doc.get("attachment-policies") or []:
        action = r.get("action") or {}
        if not 1 <= int(r.get("rule-number") or 0) <= 65535:
            say("$.attachment-policies", f"The rule number {r.get('rule-number')} is not valid.")
        if action.get("association-method") == "constant" and action.get("segment") not in names:
            say("$.attachment-policies", f"The segment {action.get('segment')} is not defined.")
        group = action.get("add-to-network-function-group")
        if group and group not in groups:
            say("$.attachment-policies", f"The network function group {group} is not defined.")
    return out


def edges(config, old):
    """Each region gets a number and addresses, and keeps them."""
    had, out = {e["EdgeLocation"]: e for e in old}, []
    given = [e for e in config["edge-locations"] if e.get("asn")]
    used = {int(e["asn"]) for e in given} | {e["Asn"] for e in old}
    ranges = [str(r).split("-") for r in config["asn-ranges"]]
    numbers = (n for r in ranges for n in range(int(r[0]), int(r[-1]) + 1))
    pools = [ipaddress.ip_network(c) for c in config.get("inside-cidr-blocks") or []]
    taken = [ipaddress.ip_network(c) for e in [*old] for c in e["InsideCidrBlocks"]]
    taken += [ipaddress.ip_network(c) for e in config["edge-locations"] for c in e.get("inside-cidr-blocks") or []]
    for e in config["edge-locations"]:
        place, before = e["location"], had.get(e["location"], {})
        asn = before.get("Asn") or int(e.get("asn") or 0) or next((n for n in numbers if n not in used), None)
        if asn is None:
            text = "There are not enough numbers in the ASN ranges."  # not checked
            refuse("CoreNetworkPolicyException", "Incorrect policy", Errors=[{"ErrorCode": "NO_ASN", "Message": text}])
        used.add(asn)
        blocks = list(e.get("inside-cidr-blocks") or before.get("InsideCidrBlocks") or [])
        for version, size in ((4, 24), (6, 64)) if not blocks else ():
            parts = chain.from_iterable(n.subnets(new_prefix=size) for n in pools if n.version == version)
            block = next((n for n in parts if not any(n.version == t.version and n.overlaps(t) for t in taken)), None)
            if block:
                taken.append(block)
                blocks.append(str(block))
        out.append({"EdgeLocation": place, "Asn": asn, "InsideCidrBlocks": blocks})
    return out


def built(doc, old):
    """The network that a policy describes."""
    names = [s["name"] for s in doc["segments"]]
    places = [e["location"] for e in doc["core-network-configuration"]["edge-locations"]]
    shares = {n: set() for n in names}
    groups = {g["name"]: {"SendVia": [], "SendTo": []} for g in doc.get("network-function-groups") or []}
    for a in doc.get("segment-actions") or []:
        if a.get("action") == "share":
            others = a.get("share-with", [])
            if isinstance(others, dict):
                others = set(names) - set(others.get("except") or [])
            others = set(names) if others == "*" or "*" in others else set(others)
            for o in (others & set(names)) - {a["segment"]}:
                shares[a["segment"]].add(o)
                shares[o].add(a["segment"])
        elif a.get("action") in ("send-via", "send-to"):
            for g in (a.get("via") or {}).get("network-function-groups") or []:
                if g in groups:
                    groups[g]["SendVia" if a["action"] == "send-via" else "SendTo"].append(a["segment"])
    return {
        "Edges": edges(doc["core-network-configuration"], old),
        "Segments": [
            {
                "Name": s["name"],
                "EdgeLocations": list(s.get("edge-locations") or places),
                "SharedSegments": sorted(shares[s["name"]]),
            }
            for s in doc["segments"]
        ],
        "NetworkFunctionGroups": [{"Name": n, "EdgeLocations": places, "Segments": s} for n, s in groups.items()],
    }


def differences(old, new):
    """The change set: what a policy adds, changes and removes."""
    out = []
    for field, kind, key in (
        ("Edges", "CORE_NETWORK_EDGE", "EdgeLocation"),
        ("Segments", "CORE_NETWORK_SEGMENT", "Name"),
    ):
        before, after = ({x[key]: x for x in net.get(field, [])} for net in (old, new))
        for name in [*before, *(n for n in after if n not in before)]:
            a, b = before.get(name), after.get(name)
            if a != b:
                c = {"Type": kind, "Action": "ADD" if a is None else "REMOVE" if b is None else "MODIFY"}
                c |= {"Identifier": name, "IdentifierPath": f"{kind}/{name}"}
                for side, x in (("PreviousValues", a), ("NewValues", b)):
                    if x:
                        c[side] = pick(x, "Asn", "InsideCidrBlocks", "EdgeLocations", "SharedSegments")
                        c[side]["EdgeLocations"] = x.get("EdgeLocations") or [name]
                        if kind == "CORE_NETWORK_SEGMENT":
                            c[side]["SegmentName"] = name
                out.append(c)
    return out


def live(core):
    return next((v for v in core["versions"] if v["id"] == core["live"]), None)


def plan(call, core, text, description=None):
    """A new version of the policy, with its change set."""
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        invalid("PolicyDocument is invalid")
    found = mistakes(doc)
    if found:
        refuse("CoreNetworkPolicyException", "Incorrect policy", Errors=found)
    old = (live(core) or {}).get("net") or {}
    net, errors = built(doc, old.get("Edges", [])), []
    places, names = {e["EdgeLocation"] for e in net["Edges"]}, {s["Name"] for s in net["Segments"]}
    for a in alive("attachment", CoreNetworkId=core["id"]):
        gone = [e for e in a["edges"] if e not in places] or [
            s for s in [a["place"].get("segment")] if s and s not in names
        ]
        if gone:
            text_ = f"{gone[0]} cannot be removed: {a['id']} is attached."
            errors.append({"ErrorCode": "ATTACHMENT_EXISTS", "Message": text_})  # not checked
    core["last"] += 1
    v = {"id": core["last"], "doc": doc, "text": text, "description": description}
    v |= {"born": now(), "run": None, "old": False, "net": net, "errors": errors}
    v["changes"] = differences(old, net)
    core["versions"].append(v)
    return v


def execute(core, v):
    for other in core["versions"]:
        other["old"] = other is not v and not other["run"]
    v["run"], core["live"] = now(), v["id"]
    for a in alive("attachment", CoreNetworkId=core["id"]):
        place, ask = seat(core, a)
        if a["held"] in (None, "PENDING_ATTACHMENT_ACCEPTANCE") and place != a["place"]:
            if ask and not a["place"].get("segment") and not a["place"].get("group"):
                a["held"] = "PENDING_ATTACHMENT_ACCEPTANCE"
            a["place"] = place


def version(core, v, short=False):
    latest = v is core["versions"][-1]
    if v["errors"]:
        state = "FAILED_GENERATION"
    elif v["run"]:
        state = "EXECUTING" if since(v["run"]) < 2 else "EXECUTION_SUCCEEDED"
    elif v["old"]:
        state = "OUT_OF_DATE"
    else:
        state = "PENDING_GENERATION" if since(v["born"]) < 1 else "READY_TO_EXECUTE"
    out = {"CoreNetworkId": core["id"], "PolicyVersionId": v["id"], "CreatedAt": v["born"], "ChangeSetState": state}
    out["Description"] = v["description"]
    if v["id"] == core["live"] or latest:
        out["Alias"] = "LIVE" if v["id"] == core["live"] else "LATEST"
    return out if short else {**out, "PolicyDocument": v["text"], "PolicyErrors": v["errors"]}


def find_version(p, core):
    x = next((v for v in core["versions"] if v["id"] == p["PolicyVersionId"]), None)
    if x is None:
        missing(str(p["PolicyVersionId"]), "core-network-policy")
    return x


# --- core networks ----------------------------------------------------------------------------------------------------


def core_network(core):
    out, v = show(core, "CREATING"), live(core)
    return {**out, **deepcopy(v["net"])} if v else out


@on("CreateCoreNetwork")
def create_core(call, p):
    gn = world(p)
    there = alive("core", GlobalNetworkId=gn)
    if there:
        exists(there[0]["id"])
    core = make("core", p.get("Tags"), GlobalNetworkId=gn, Description=p.get("Description"))
    core |= {"versions": [], "live": None, "last": 0, "lists": {}, "policy": None}
    if p.get("PolicyDocument"):
        try:
            execute(core, plan(call, core, p["PolicyDocument"]))
        except Ready:
            del things("core")[core["id"]]
            raise
    return {"CoreNetwork": core_network(core)}


@on("GetCoreNetwork")
def get_core(call, p):
    return {"CoreNetwork": core_network(find("core", p["CoreNetworkId"], False))}


@on("ListCoreNetworks")
def list_cores(call, p):
    names = ("CoreNetworkId", "CoreNetworkArn", "GlobalNetworkId", "State", "Description", "Tags")
    found = [{**pick(core_network(x), *names), "OwnerAccountId": ACCOUNT} for x in things("core").values()]
    return listed(call, "CoreNetworks", found)


@on("UpdateCoreNetwork")
def update_core(call, p):
    core = find("core", p["CoreNetworkId"])
    update(core, p, "Description")
    return {"CoreNetwork": core_network(core)}


@on("DeleteCoreNetwork")
def delete_core(call, p):
    core = find("core", p["CoreNetworkId"])
    left = [x["id"] for k in ("attachment", "peering") for x in alive(k, CoreNetworkId=core["id"])]
    if left:
        # words not checked
        invalid(f"Core network {core['id']} cannot be deleted due to existing attachments or peerings ({left[0]}).")
    core["gone"] = now()
    return {"CoreNetwork": core_network(core)}


@on("PutCoreNetworkPolicy")
def put_policy(call, p):
    core = find("core", p["CoreNetworkId"])
    if p.get("LatestVersionId") and core["versions"] and p["LatestVersionId"] != core["versions"][-1]["id"]:
        # words not checked
        refuse(
            "ConflictException", "This is not the latest version.", ResourceId=core["id"], ResourceType="core-network"
        )
    return {"CoreNetworkPolicy": version(core, plan(call, core, p["PolicyDocument"], p.get("Description")))}


@on("GetCoreNetworkPolicy")
def get_policy(call, p):
    core = find("core", p["CoreNetworkId"])
    if p.get("PolicyVersionId"):
        v = find_version(p, core)
    else:
        v = live(core) if p.get("Alias") == "LIVE" else next(reversed(core["versions"]), None)
    if v is None:
        missing(core["id"], "core-network-policy")
    return {"CoreNetworkPolicy": version(core, v)}


@on("ListCoreNetworkPolicyVersions")
def list_versions(call, p):
    core = find("core", p["CoreNetworkId"])
    return listed(call, "CoreNetworkPolicyVersions", [version(core, v, True) for v in reversed(core["versions"])])


@on("DeleteCoreNetworkPolicyVersion")
def delete_version(call, p):
    core = find("core", p["CoreNetworkId"])
    v = find_version(p, core)
    if v["id"] == core["live"]:
        invalid("The LIVE policy version cannot be deleted.")  # words not checked
    out = version(core, v)
    core["versions"].remove(v)
    return {"CoreNetworkPolicy": out}


@on("RestoreCoreNetworkPolicyVersion")
def restore_version(call, p):
    core = find("core", p["CoreNetworkId"])
    v = find_version(p, core)
    return {"CoreNetworkPolicy": version(core, plan(call, core, v["text"], v["description"]))}


@on("ExecuteCoreNetworkChangeSet")
def execute_changes(call, p):
    core = find("core", p["CoreNetworkId"])
    v = find_version(p, core)
    if version(core, v)["ChangeSetState"] != "READY_TO_EXECUTE":
        refuse("ValidationException", "Change set state for policy is invalid.", Reason="FieldValidationFailed")
    if stage(core, "CREATING") != "AVAILABLE":
        invalid(f"Core network {core['id']} is not available.")  # words not checked
    execute(core, v)
    core["changed"] = now()
    return {}


@on("GetCoreNetworkChangeSet")
def change_set(call, p):
    return listed(call, "CoreNetworkChanges", deepcopy(find_version(p, find("core", p["CoreNetworkId"]))["changes"]))


@on("GetCoreNetworkChangeEvents")
def change_events(call, p):
    v = find_version(p, find("core", p["CoreNetworkId"]))
    status = "NOT_STARTED" if not v["run"] else "IN_PROGRESS" if since(v["run"]) < 2 else "COMPLETE"
    found = []
    for c in v["changes"]:
        place = "SegmentName" if c["Type"] == "CORE_NETWORK_SEGMENT" else "EdgeLocation"
        e = {**pick(c, "Type", "Action", "IdentifierPath"), "Status": status, "EventTime": v["run"] or v["born"]}
        found.append({**e, "Values": {place: c["Identifier"]}})
    return listed(call, "CoreNetworkChangeEvents", found)


# --- attachments ------------------------------------------------------------------------------------------------------

TYPES = {  # type: the name of its answers
    "VPC": "VpcAttachment",
    "CONNECT": "ConnectAttachment",
    "SITE_TO_SITE_VPN": "SiteToSiteVpnAttachment",
    "TRANSIT_GATEWAY_ROUTE_TABLE": "TransitGatewayRouteTableAttachment",
    "DIRECT_CONNECT_GATEWAY": "DirectConnectGatewayAttachment",
}


def holds(c, a, tags):
    """One condition of a rule."""
    kind = c.get("type")
    if kind == "any":
        return True
    if kind in ("tag-exists", "tag-name"):
        return c.get("key", c.get("value")) in tags
    if kind == "tag-value":
        have = [tags[c["key"]]] if c.get("key") in tags else []
    else:
        have = {
            "resource-id": [a["resource"].split("/")[-1]],
            "region": a["edges"],
            "attachment-type": [a["data"]["AttachmentType"].lower().replace("_", "-")],
            "account": [ACCOUNT],
            "account-id": [ACCOUNT],
        }.get(kind, [])
    test = {
        "equals": lambda h, v: h == v,
        "not-equals": lambda h, v: h != v,
        "contains": lambda h, v: v in h,
        "begins-with": lambda h, v: h.startswith(v),
    }.get(c.get("operator", "equals"), lambda h, v: False)
    return any(test(h, str(c.get("value"))) for h in have)


def seat(core, a):
    """(where the policy puts an attachment, does somebody have to accept it). The lowest rule that fits decides."""
    v, tags = live(core), {t["Key"]: t.get("Value", "") for t in a["tags"]}
    for rule in sorted(v["doc"].get("attachment-policies") or [], key=lambda r: int(r["rule-number"])) if v else ():
        test = any if rule.get("condition-logic") == "or" else all
        if not test(holds(c, a, tags) for c in rule.get("conditions") or []):
            continue
        action, number = rule["action"], int(rule["rule-number"])
        group = action.get("add-to-network-function-group")
        if group:
            home = next((g for g in v["doc"].get("network-function-groups") or [] if g["name"] == group), {})
            place = {"rule": number, "group": group}
        else:
            name = action.get("segment")
            if action.get("association-method") == "tag":
                name = tags.get(action.get("tag-value-of-key"))
            home = next((s for s in v["doc"]["segments"] if s["name"] == name), None)
            if home is None:  # the value of the tag is not the name of a segment
                return {}, False
            place = {"rule": number, "segment": name}
        ask = yes(home.get("require-attachment-acceptance", True)) or yes(action.get("require-acceptance"))
        return place, ask
    return {}, False


def attachment_state(a):
    if a["gone"]:
        return "DELETING"
    if since(a["born"]) < 2:
        return "CREATING"
    if a["held"]:
        return a["held"]
    return a["busy"] if a["changed"] and since(a["changed"]) < 2 else "AVAILABLE"


def spot(place):
    out = {"AttachmentPolicyRuleNumber": place.get("rule"), "SegmentName": place.get("segment")}
    return {k: v for k, v in {**out, "NetworkFunctionGroupName": place.get("group")}.items() if v}


def attachment(a):
    out = {
        "CoreNetworkArn": f"arn:aws:networkmanager::{ACCOUNT}:core-network/{a['data']['CoreNetworkId']}",
        "AttachmentId": a["id"],
        "OwnerAccountId": ACCOUNT,
        **a["data"],
        "State": attachment_state(a),
        "ResourceArn": a["resource"],
        **spot(a["place"]),
        "Tags": deepcopy(a["tags"]),
        "CreatedAt": a["born"],
        "UpdatedAt": a["changed"] or a["born"],
        "LastModificationErrors": [],
    }
    if a["data"]["AttachmentType"] == "DIRECT_CONNECT_GATEWAY":
        out["EdgeLocations"] = list(a["edges"])
    else:
        out["EdgeLocation"] = a["edges"][0]
    if a["wish"] is not None:
        field = "ProposedNetworkFunctionGroupChange" if a["wish"].get("group") else "ProposedSegmentChange"
        out[field] = {**spot(a["wish"]), "Tags": deepcopy(a["tags"])}
    return out


def full(a):
    return {TYPES[a["data"]["AttachmentType"]]: {"Attachment": attachment(a), **deepcopy(a["own"])}}


def busy(a, word="UPDATING"):
    a["busy"], a["changed"] = word, now()


def available(core, places):
    known = {e["EdgeLocation"] for e in (live(core) or {"net": {"Edges": []}})["net"]["Edges"]}
    for place in places:
        if place not in known:
            invalid(f"Core Network edge location ({place}) not available.")


def new_attachment(p, core, kind, places, resource, **own):
    available(core, places)
    for a in alive("attachment", CoreNetworkId=core["id"], AttachmentType=kind):
        if a["resource"] == resource and kind != "CONNECT":
            exists(a["id"])
    a = make("attachment", p.get("Tags"), CoreNetworkId=core["id"], AttachmentType=kind)
    a |= {"edges": list(places), "resource": resource, "own": own, "label": p.get("RoutingPolicyLabel") or None}
    a |= {"held": None, "wish": None, "busy": "UPDATING"}
    a["place"], ask = seat(core, a)
    a["held"] = "PENDING_ATTACHMENT_ACCEPTANCE" if ask else None
    return a


def find_attachment(p, kind=None):
    a = find("attachment", p["AttachmentId"], False)
    if kind and a["data"]["AttachmentType"] != kind:
        missing(p["AttachmentId"], "attachment")
    return a


BUSY = ("AVAILABLE", "UPDATING", "PENDING_NETWORK_UPDATE")  # a change may follow another one at once


def needs(a, *states):
    """An attachment can be changed, accepted or deleted only in some states."""
    state = attachment_state(a)
    if state not in states:
        invalid(f"Attachment state is invalid. attachment id: {a['id']}")  # words not checked
    return state


def getter(kind, word):
    @on("Get" + word)
    def get(call, p):
        return full(find_attachment(p, kind))


for _kind, _word in TYPES.items():
    getter(_kind, _word)


def subnets(vpc, arns, there=()):
    """The subnets of an attachment: all in the network, one for each zone."""
    zones = {}
    for arn in [*there, *arns]:
        id_, region = arn.split("/")[-1], arn.split(":")[3]
        s = backend("ec2", region).subnets if arn.count(":") >= 5 else {}
        found = next((zone[id_] for zone in s.values() if id_ in zone), None)
        if found is None:
            missing(arn, "subnet")
        if found.vpc_id != vpc:
            invalid(f"Subnet {id_} does not belong to {vpc}.")  # words not checked
        if found.availability_zone in zones:
            # words not checked
            invalid(f"Subnets {zones[found.availability_zone]} and {id_} are in the same Availability Zone.")
        zones[found.availability_zone] = id_


@on("CreateVpcAttachment")
def attach_vpc(call, p):
    core, arn = find("core", p["CoreNetworkId"]), p["VpcArn"]
    m = re.fullmatch(r"arn:aws[\w-]*:ec2:([\w-]+):\d{12}:vpc/(vpc-\w+)", arn)
    if not m or m[2] not in backend("ec2", m[1]).vpcs:
        missing(arn, "vpc")
    available(core, [m[1]])
    subnets(m[2], p["SubnetArns"])
    options = {"Ipv6Support": False, "ApplianceModeSupport": False}
    options |= {"DnsSupport": True, "SecurityGroupReferencingSupport": True, **(p.get("Options") or {})}
    return full(new_attachment(p, core, "VPC", [m[1]], arn, SubnetArns=p["SubnetArns"], Options=options))


@on("UpdateVpcAttachment")
def update_vpc(call, p):
    a = find_attachment(p, "VPC")
    needs(a, *BUSY)
    left = [s for s in a["own"]["SubnetArns"] if s not in (p.get("RemoveSubnetArns") or [])]
    new = [s for s in p.get("AddSubnetArns") or [] if s not in left]
    if not left + new:
        invalid("At least one subnet is required.")  # words not checked
    subnets(a["resource"].split("/")[-1], new, left)
    a["own"]["SubnetArns"] = left + new
    a["own"]["Options"] |= p.get("Options") or {}
    busy(a)
    return full(a)


@on("CreateConnectAttachment")
def attach_connect(call, p):
    core, carrier = find("core", p["CoreNetworkId"]), find("attachment", p["TransportAttachmentId"])
    if attachment_state(carrier) != "AVAILABLE":
        wrong("transportAttachmentId", "Transport attachment state is invalid.")
    if carrier["data"]["AttachmentType"] != "VPC" or carrier["edges"] != [p["EdgeLocation"]]:
        wrong("transportAttachmentId", "Transport attachment is not a VPC of this edge location.")  # words not checked
    options = {"Protocol": (p.get("Options") or {}).get("Protocol") or "GRE"}
    own = {"TransportAttachmentId": carrier["id"], "Options": options}
    return full(new_attachment(p, core, "CONNECT", [p["EdgeLocation"]], arn_of(carrier), **own))


@on("CreateSiteToSiteVpnAttachment")
def attach_vpn(call, p):
    core, arn = find("core", p["CoreNetworkId"]), p["VpnConnectionArn"]
    ec2, vpn = in_ec2(arn, "vpn-connection")
    available(core, [ec2.region])
    if any(vpn["data"].get(k) for k in ("VpnGatewayId", "TransitGatewayId", "CoreNetworkArn")):
        invalid(f"VPN connection {vpn['id']} is already associated with a gateway.")  # words not checked
    a = new_attachment(p, core, "SITE_TO_SITE_VPN", [ec2.region], arn, VpnConnectionArn=arn)
    vpn["data"] |= {"CoreNetworkArn": arn_of(core), "CoreNetworkAttachmentArn": arn_of(a)}
    return full(a)


@on("CreateDirectConnectGatewayAttachment")
def attach_line(call, p):
    core, arn = find("core", p["CoreNetworkId"]), p["DirectConnectGatewayArn"]
    gate = SHELVES["directconnect", "", "gateway"].get(arn.split("/")[-1])
    if gate is None or gate["gone"] or ":directconnect:" not in arn:
        missing(arn, "dx-gateway")
    a = new_attachment(p, core, "DIRECT_CONNECT_GATEWAY", p["EdgeLocations"], arn, DirectConnectGatewayArn=arn)
    try:
        join_core(call, gate["id"], core["id"], a["id"])
    except Exception as e:  # the words of Direct Connect
        del things("attachment")[a["id"]]
        invalid(str(getattr(e, "message", e)))
    return full(a)


@on("UpdateDirectConnectGatewayAttachment")
def update_line(call, p):
    a = find_attachment(p, "DIRECT_CONNECT_GATEWAY")
    needs(a, *BUSY)
    available(find("core", a["data"]["CoreNetworkId"]), p.get("EdgeLocations") or [])
    a["edges"] = list(p.get("EdgeLocations") or a["edges"])
    busy(a)
    return full(a)


@on("CreateTransitGatewayRouteTableAttachment")
def attach_table(call, p):
    peering, arn = find("peering", p["PeeringId"]), p["TransitGatewayRouteTableArn"]
    ec2, table = in_ec2(arn, "transit-gateway-route-table")
    if stage(peering, "CREATING") != "AVAILABLE":
        invalid(f"Peering state is invalid. peering id: {peering['id']}")  # words not checked
    if not peering["gate"].endswith("/" + table["data"]["TransitGatewayId"]):
        # words not checked
        invalid(f"Route table {table['id']} does not belong to the transit gateway of {peering['id']}.")
    core = find("core", peering["data"]["CoreNetworkId"])
    own = {"PeeringId": peering["id"], "TransitGatewayRouteTableArn": arn}
    return full(new_attachment(p, core, "TRANSIT_GATEWAY_ROUTE_TABLE", [ec2.region], arn, **own))


@on("ListAttachments")
def list_attachments(call, p):
    found = [
        attachment(a)
        for a in things("attachment").values()
        if all(p.get(k) in (None, a["data"][k]) for k in ("CoreNetworkId", "AttachmentType"))
        if p.get("EdgeLocation") in (None, *a["edges"]) and p.get("State") in (None, attachment_state(a))
    ]
    return listed(call, "Attachments", found)


@on("AcceptAttachment")
def accept(call, p):
    a = find_attachment(p)
    state = needs(a, "PENDING_ATTACHMENT_ACCEPTANCE", "PENDING_TAG_ACCEPTANCE")
    if a["wish"] is not None:
        a["place"], a["wish"] = a["wish"], None
    a["held"] = None
    busy(a, "CREATING" if state == "PENDING_ATTACHMENT_ACCEPTANCE" else "PENDING_NETWORK_UPDATE")
    return {"Attachment": attachment(a)}


@on("RejectAttachment")
def reject(call, p):
    a = find_attachment(p)
    if needs(a, "PENDING_TAG_ACCEPTANCE", "PENDING_ATTACHMENT_ACCEPTANCE", "AVAILABLE") == "PENDING_TAG_ACCEPTANCE":
        a["held"], a["wish"] = None, None  # it stays where it is
    else:
        a["held"], a["changed"] = "REJECTED", now()
    return {"Attachment": attachment(a)}


@on("DeleteAttachment")
def delete_attachment(call, p):
    a = find("attachment", p["AttachmentId"])
    needs(a, *BUSY, "REJECTED")
    rider = next((b for b in alive("attachment") if b["own"].get("TransportAttachmentId") == a["id"]), None)
    if rider:
        text = f"VPC attachment ({a['id']}) cannot be deleted due to existing Connect attachment ({rider['id']})."
        invalid(text)
    peer = next(iter(alive("peer", ConnectAttachmentId=a["id"])), None)
    if peer:
        # words not checked
        invalid(f"Connect attachment ({a['id']}) cannot be deleted due to existing Connect peer ({peer['id']}).")
    a["gone"] = now()
    leave_core(call, a["id"])
    vpn = of_ec2(a["resource"].split("/")[-1])[1] if a["data"]["AttachmentType"] == "SITE_TO_SITE_VPN" else None
    if vpn:
        vpn["data"].pop("CoreNetworkArn", None)
        vpn["data"].pop("CoreNetworkAttachmentArn", None)
    return {"Attachment": attachment(a)}


def moved(a):
    """The tags of an attachment have changed: perhaps it belongs to another segment now."""
    core = find("core", a["data"]["CoreNetworkId"])
    place, ask = seat(core, a)
    if a["held"] == "PENDING_ATTACHMENT_ACCEPTANCE":
        a["place"], a["held"] = place, a["held"] if ask else None
    elif place == a["place"]:
        a["held"], a["wish"] = (None if a["held"] == "PENDING_TAG_ACCEPTANCE" else a["held"]), None
    elif ask:
        a["held"], a["wish"] = "PENDING_TAG_ACCEPTANCE", place
    else:
        a["place"] = place
        busy(a, "PENDING_NETWORK_UPDATE")


# --- peers behind a Connect attachment --------------------------------------------------------------------------------


@on("CreateConnectPeer")
def create_peer(call, p):
    a = find("attachment", p["ConnectAttachmentId"])
    if a["data"]["AttachmentType"] != "CONNECT":
        missing(a["id"], "attachment")
    if attachment_state(a) != "AVAILABLE":
        invalid(f"Connect attachment state is invalid. attachment id: {a['id']}")
    core, there = find("core", a["data"]["CoreNetworkId"]), alive("peer", ConnectAttachmentId=a["id"])
    if len(there) >= 4:
        text = "Maximum number of Connect peers per Connect attachment is 4."  # words not checked
        refuse("ServiceQuotaExceededException", text, LimitCode="", ServiceCode=SERVICE)
    edge = next(e for e in live(core)["net"]["Edges"] if e["EdgeLocation"] == a["edges"][0])
    asn = int((p.get("BgpOptions") or {}).get("PeerAsn") or edge["Asn"])
    protocol, inside, own = (
        a["own"]["Options"]["Protocol"],
        p.get("InsideCidrBlocks") or [],
        p.get("CoreNetworkAddress"),
    )
    bgp = lambda own_, far: {
        "CoreNetworkAsn": edge["Asn"],
        "PeerAsn": asn,
        "CoreNetworkAddress": own_,
        "PeerAddress": far,
    }
    if protocol == "GRE":
        if not inside:
            wrong("insideCidrBlocks", "Inside CIDR blocks are required.")  # words not checked
        nets = [ipaddress.ip_network(b, strict=False) for b in inside]
        if not own:
            used = {x["own"]["CoreNetworkAddress"] for x in alive("peer", CoreNetworkId=core["id"])}
            hosts = chain.from_iterable(ipaddress.ip_network(b).hosts() for b in edge["InsideCidrBlocks"])
            own = next((str(h) for h in hosts if str(h) not in used), None)
            if own is None:
                invalid(f"No inside CIDR block is associated with {edge['EdgeLocation']}.")  # words not checked
        sessions = [bgp(str(n[i]), str(n[1])) for n in nets for i in (2, 3)]
        config = {"CoreNetworkAddress": own, "InsideCidrBlocks": inside}
    else:
        id_ = (p.get("SubnetArn") or "").split("/")[-1]
        zones = backend("ec2", edge["EdgeLocation"]).subnets.values()
        net = next((z[id_].cidr_block for z in zones if id_ in z), None)
        if net is None:
            missing(p.get("SubnetArn") or "", "subnet")
        ends = random.sample([str(h) for h in list(ipaddress.ip_network(net).hosts())[4:250]], 2)
        sessions, config = [bgp(e, p["PeerAddress"]) for e in ends], {}
    config |= {"PeerAddress": p["PeerAddress"], "Protocol": protocol, "BgpConfigurations": sessions}
    data = {"CoreNetworkId": core["id"], "ConnectAttachmentId": a["id"], "EdgeLocation": edge["EdgeLocation"]}
    x = make("peer", p.get("Tags"), **data, SubnetArn=p.get("SubnetArn"))
    x["own"] = {"Configuration": config, "CoreNetworkAddress": own}
    return {"ConnectPeer": peer_of_core(x)}


def peer_of_core(x):
    return {**show(x, "CREATING"), **deepcopy(x["own"]), "LastModificationErrors": []}


@on("GetConnectPeer")
def get_peer(call, p):
    return {"ConnectPeer": peer_of_core(find("peer", p["ConnectPeerId"], False))}


@on("ListConnectPeers")
def list_peers(call, p):
    names, found = ("CoreNetworkId", "ConnectAttachmentId"), []
    for x in things("peer").values():
        if all(p.get(k) in (None, x["data"][k]) for k in names):
            out = show(x, "CREATING")
            found.append({**out, "ConnectPeerState": out.pop("State")})
    return listed(call, "ConnectPeers", found)


@on("DeleteConnectPeer")
def delete_peer(call, p):
    x = find("peer", p["ConnectPeerId"])
    x["gone"] = now()
    for y in alive("of core peer", ConnectPeerId=x["id"]):
        y["gone"] = now()
    return {"ConnectPeer": peer_of_core(x)}


# --- peerings with transit gateways -----------------------------------------------------------------------------------


def peering(x):
    out = show(x, "CREATING")
    out |= {"CoreNetworkArn": f"arn:aws:networkmanager::{ACCOUNT}:core-network/{x['data']['CoreNetworkId']}"}
    return {**out, "OwnerAccountId": ACCOUNT, "ResourceArn": x["gate"], "LastModificationErrors": []}


def gate_peering(x):
    link = {"TransitGatewayArn": x["gate"], "TransitGatewayPeeringAttachmentId": x["link"]}
    return {"TransitGatewayPeering": {"Peering": peering(x), **link}}


@on("CreateTransitGatewayPeering")
def create_peering(call, p):
    core, arn = find("core", p["CoreNetworkId"]), p["TransitGatewayArn"]
    ec2, gate = in_ec2(arn, "transit-gateway")
    available(core, [ec2.region])
    for x in alive("peering", CoreNetworkId=core["id"]):
        if x["gate"] == arn:
            exists(x["id"])
    edge = next(e for e in live(core)["net"]["Edges"] if e["EdgeLocation"] == ec2.region)
    if gate["data"]["Options"]["AmazonSideAsn"] == edge["Asn"]:
        # words not checked
        invalid(f"The ASN of the transit gateway and of the core network edge must be different ({edge['Asn']}).")
    ends = {
        "RequesterTgwInfo": {"CoreNetworkId": core["id"], "OwnerId": ACCOUNT, "Region": ec2.region},
        "AccepterTgwInfo": {"TransitGatewayId": gate["id"], "OwnerId": ACCOUNT, "Region": ec2.region},
    }
    link = attach(ec2, gate["id"], "peering", core["id"], **ends, Options={"DynamicRouting": "enable"})
    link["accepted"] = True
    data = {"CoreNetworkId": core["id"], "PeeringType": "TRANSIT_GATEWAY", "EdgeLocation": ec2.region}
    x = make("peering", p.get("Tags"), **data)
    x |= {"gate": arn, "link": link["id"]}
    return gate_peering(x)


@on("GetTransitGatewayPeering")
def get_peering(call, p):
    return gate_peering(find("peering", p["PeeringId"], False))


@on("ListPeerings")
def list_peerings(call, p):
    found = [
        peering(x)
        for x in things("peering").values()
        if all(p.get(k) in (None, x["data"][k]) for k in ("CoreNetworkId", "PeeringType", "EdgeLocation"))
        if p.get("State") in (None, stage(x, "CREATING"))
    ]
    return listed(call, "Peerings", found)


@on("DeletePeering")
def delete_peering(call, p):
    x = find("peering", p["PeeringId"])
    rider = next((a["id"] for a in alive("attachment") if a["own"].get("PeeringId") == x["id"]), None)
    if rider:
        # words not checked
        invalid(f"Peering ({x['id']}) cannot be deleted due to existing route table attachment ({rider}).")
    x["gone"] = now()
    ec2 = SimpleNamespace(service="ec2", region=x["data"]["EdgeLocation"], params={})
    if not LINK.shelf(ec2).get(x["link"], {"gone": True})["gone"]:
        unlink(ec2, x["link"])
    return {"Peering": peering(x)}


# --- labels for routing policies, lists of addresses, rights ----------------------------------------------------------


def policies_for(core, label):
    """The routing policies that the policy gives to attachments with this label."""
    v = live(core)
    for r in sorted(
        (v or {"doc": {}})["doc"].get("attachment-routing-policy-rules") or [], key=lambda r: r["rule-number"]
    ):
        if all(c.get("type") == "routing-policy-label" and c.get("value") == label for c in r.get("conditions") or []):
            return list((r.get("action") or {}).get("associate-routing-policies") or [])
    return []


@on("PutAttachmentRoutingPolicyLabel")
def put_label(call, p):
    a = find_attachment(p)
    if a["data"]["CoreNetworkId"] != find("core", p["CoreNetworkId"])["id"]:
        missing(a["id"], "attachment")
    a["label"] = p["RoutingPolicyLabel"]
    busy(a)
    return pick(p, "CoreNetworkId", "AttachmentId", "RoutingPolicyLabel")


@on("RemoveAttachmentRoutingPolicyLabel")
def remove_label(call, p):
    a, core = find_attachment(p), find("core", p["CoreNetworkId"])
    if a["data"]["CoreNetworkId"] != core["id"] or not a["label"]:
        missing(a["id"], "attachment-routing-policy-label")
    old, a["label"] = a["label"], None
    busy(a)
    return {"CoreNetworkId": core["id"], "AttachmentId": a["id"], "RoutingPolicyLabel": old}


@on("ListAttachmentRoutingPolicyAssociations")
def list_labels(call, p):
    core, found = find("core", p["CoreNetworkId"]), []
    for a in alive("attachment", CoreNetworkId=core["id"]):
        if a["label"] and p.get("AttachmentId") in (None, a["id"]):
            x = {"AttachmentId": a["id"], "RoutingPolicyLabel": a["label"], "PendingRoutingPolicies": []}
            found.append({**x, "AssociatedRoutingPolicies": policies_for(core, a["label"])})
    return listed(call, "AttachmentRoutingPolicyAssociations", found)


@on("CreateCoreNetworkPrefixListAssociation")
def add_list(call, p):
    core, arn, alias = find("core", p["CoreNetworkId"]), p["PrefixListArn"], p["PrefixListAlias"]
    region = arn.split(":")[3] if arn.count(":") >= 5 else call.region
    if arn.split("/")[-1] not in backend("ec2", region).managed_prefix_lists:
        missing(arn, "prefix-list")
    if arn in core["lists"] or alias in core["lists"].values():
        text = f"The prefix list or the alias {alias} is already associated."  # words not checked
        refuse("ConflictException", text, ResourceId=arn, ResourceType="prefix-list")
    core["lists"][arn], core["changed"] = alias, now()
    return {"CoreNetworkId": core["id"], "PrefixListArn": arn, "PrefixListAlias": alias}


@on("ListCoreNetworkPrefixListAssociations")
def lists(call, p):
    core = find("core", p["CoreNetworkId"])
    found = [
        {"CoreNetworkId": core["id"], "PrefixListArn": arn, "PrefixListAlias": alias}
        for arn, alias in core["lists"].items()
        if p.get("PrefixListArn") in (None, arn)
    ]
    return listed(call, "PrefixListAssociations", found)


@on("DeleteCoreNetworkPrefixListAssociation")
def remove_list(call, p):
    core = find("core", p["CoreNetworkId"])
    if core["lists"].pop(p["PrefixListArn"], None) is None:
        missing(p["PrefixListArn"], "prefix-list")
    core["changed"] = now()
    return pick(p, "CoreNetworkId", "PrefixListArn")


def by_arn(arn):
    """Anything here that has tags."""
    m = re.fullmatch(r"arn:aws[\w-]*:networkmanager::\d{12}:([\w-]+)/(?:[\w-]+/)?([\w-]+)", arn)
    kind = next((k for k, names in NAMES.items() if m and names[2] == m[1]), None)
    if kind is None:
        invalid(f"Invalid ARN: {arn}")  # words not checked
    return find(kind, m[2])


@on("PutResourcePolicy", "GetResourcePolicy", "DeleteResourcePolicy")
def rights(call, p):
    core = by_arn(p["ResourceArn"])
    if core["kind"] != "core":
        invalid("Only core networks can have a resource policy.")  # words not checked
    if call.operation[0] == "G":
        return {"PolicyDocument": core["policy"]} if core["policy"] else {}
    core["policy"] = p.get("PolicyDocument")
    return {}


# --- tags -------------------------------------------------------------------------------------------------------------


@on("ListTagsForResource")
def list_tags(call, p):
    return {"TagList": deepcopy(by_arn(p["ResourceArn"])["tags"])}


@on("TagResource", "UntagResource")
def tag(call, p):
    x = by_arn(p["ResourceArn"])
    x["tags"] = by_key(tagged(x["tags"], p["Tags"]) if call.operation[0] == "T" else untagged(x["tags"], p["TagKeys"]))
    if x["kind"] == "attachment":
        moved(x)
    return {}


# --- everything that belongs to a global network ----------------------------------------------------------------------


def resources(gn):
    """(type, thing, region) of what Network Manager itself keeps, and of the transit gateways."""
    cores = {c["id"] for c in alive("core", GlobalNetworkId=gn)}
    for kind in ("site", "link", "device", "connection", "core", "attachment", "peer", "peering"):
        for x in alive(kind):
            if x["data"].get("GlobalNetworkId") == gn or x["data"].get("CoreNetworkId") in cores:
                yield NAMES[kind][2], arn_of(x), x, (x.get("edges") or [x["data"].get("EdgeLocation")])[0]
    for x in alive("registration", GlobalNetworkId=gn):
        ec2, gate = of_ec2(x["id"].split("/")[-1])
        if gate:
            yield "transit-gateway", x["id"], gate, ec2.region


@on("GetNetworkResourceCounts")
def count(call, p):
    kinds = [kind for kind, *_ in resources(world(p)) if p.get("ResourceType") in (None, kind)]
    found = [{"ResourceType": k, "Count": kinds.count(k)} for k in sorted(set(kinds))]
    return listed(call, "NetworkResourceCounts", found)


@on("GetNetworkResources")
def network_resources(call, p):
    found = []
    for kind, arn, x, region in resources(world(p)):
        out = {
            "ResourceType": kind,
            "ResourceArn": arn,
            "ResourceId": x["id"],
            "AccountId": ACCOUNT,
            "AwsRegion": region,
        }
        out |= {"CoreNetworkId": x["data"].get("CoreNetworkId") or (x["id"] if kind == "core-network" else None)}
        out["RegisteredGatewayArn"] = arn if kind == "transit-gateway" else None
        names = ("CoreNetworkId", "RegisteredGatewayArn", "AwsRegion", "AccountId", "ResourceType", "ResourceArn")
        if all(p.get(k) in (None, out[k]) for k in names):
            text = json.dumps({**x["data"]}, default=str)
            found.append({**out, "Definition": text, "DefinitionTimestamp": now(), "Tags": x["tags"], "Metadata": {}})
    return listed(call, "NetworkResources", found)
