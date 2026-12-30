"""Direct Connect: lines to a place of AWS, bundles of lines, the interfaces on them, and gateways to your networks.

There are no recordings: a real line is a cable that somebody plugs in. Everything here is from the documentation (the
API, the user guide, the examples of the AWS CLI). moto has only the lines, so nothing of moto is used.
On AWS a line needs days. Here it is ready after a moment, and it may be used at once.
There is one account. An interface or line for another account can be made, and then accepted by the same program.
"""

import hashlib
import ipaddress
import random
import re
import secrets
import string
from functools import wraps
from types import SimpleNamespace
from xml.sax.saxutils import escape

from ..layer import ACCOUNT, LOCKS, Refuse, backend, now
from ..layer import instead as rule
from ..shelves import SHELVES, deepcopy, page, pick, since, tidy, uid
from .connections import LINK, attach, unlink

SERVICE = "directconnect"
WAIT, SEEN = 2, 5  # seconds until something is ready or gone, and that a deleted line can still be seen
WORLD = {"gateway", "association", "proposal"}  # they belong to no region
LETTERS = string.ascii_lowercase + string.digits
PLACES = {  # a few of the real ones: region: (code, name)
    "us-east-1": [("EqDC2", "Equinix DC2/DC11, Ashburn, VA"), ("CSVA1", "CoreSite VA1, Reston, VA")],
    "us-west-1": [("EqSV5", "Equinix SV5, San Jose, CA")],
    "us-west-2": [("EqSe2", "Equinix SE2, Seattle, WA")],
    "eu-central-1": [("EqFA5", "Equinix FR5, Frankfurt, DEU")],
    "ap-southeast-1": [("EqSG2", "Equinix SG2, Singapore, SGP")],
    "ap-southeast-2": [("EqSY3", "Equinix SY3, Sydney, AUS")],
    "ap-northeast-1": [("EqTY2", "Equinix TY2, Tokyo, JPN")],
    "sa-east-1": [("TNDB", "NAP do Brasil, Barueri, Sao Paulo"), ("TIVIT", "Tivit - Site Transamerica (Sao Paulo)")],
}
SPEEDS = {"1Gbps": 5000, "10Gbps": 5000, "100Gbps": 30000, "400Gbps": 50000}  # and how many routes such a line takes
HOSTED = {
    "50Mbps",
    "100Mbps",
    "200Mbps",
    "300Mbps",
    "400Mbps",
    "500Mbps",
    "1Gbps",
    "2Gbps",
    "5Gbps",
    "10Gbps",
    "25Gbps",
}


def instead(*operations):
    """The rules here look into EC2 too, so EC2 has to wait for them."""

    def add(f):
        @wraps(f)
        def alone(call):
            with LOCKS["ec2"]:
                return f(call)

        return rule(SERVICE, *operations)(alone)

    return add


def no(text, code="DirectConnectClientException"):
    raise Refuse(code, text)


def short(kind):
    return f"{kind}-f" + "".join(secrets.choice(LETTERS) for _ in range(7))


def things(call, kind):
    after = WAIT + SEEN if kind in ("line", "bundle", "interface") else WAIT
    return tidy(SHELVES[SERVICE, "" if kind in WORLD else call.region, kind], "gone", after)


def alive(call, kind, **fields):
    return [
        x
        for x in things(call, kind).values()
        if not x["gone"] and all(x["data"].get(k) == v for k, v in fields.items())
    ]


def everywhere(kind):
    """Things of all regions: a gateway belongs to the whole world, its interfaces do not."""
    shelves = [s for (service, _, k), s in list(SHELVES.items()) if service == SERVICE and k == kind]
    return [x for s in shelves for x in s.values() if not x["gone"]]


def tags_of(asked):
    keys = [t["key"] for t in asked or []]
    if len(keys) != len(set(keys)):
        no("A tag key was specified more than once.", "DuplicateTagKeysException")  # words not checked
    if len(keys) > 50:
        no("You have reached the limit on the number of tags.", "TooManyTagsException")  # words not checked
    return [{"value": "", **t} for t in asked or []]


def make(call, kind, id_, tags=None, **data):
    x = {"id": id_, "region": call.region, "born": now(), "gone": None, "held": None}
    x |= {"tags": tags_of(tags), "data": {k: v for k, v in data.items() if v is not None}}
    things(call, kind)[id_] = x
    return x


def stage(x, start="pending", ready="available"):
    """held: the state of something that waits for the other account."""
    if x["gone"]:
        return "deleted" if since(x["gone"]) > WAIT else "deleting"
    return x["held"] or (ready if since(x["born"]) > WAIT else start)


def listed(call, field, items):
    part, more = page(call, items, "maxResults", "nextToken", "nextToken")
    return {field: part, **more}


# --- what EC2 knows ---------------------------------------------------------------------------------------------------


def of_ec2(id_):
    """(a call to EC2 in the region of this thing, the thing)"""
    for (service, region, _), s in list(SHELVES.items()):
        x = s.get(id_) if service == "ec2" else None
        if isinstance(x, dict) and "tags" in x and not x.get("gone"):
            return SimpleNamespace(service="ec2", region=region, params={}), x
    return None, None


def vpc_of(x):
    return next((v for v, a in x["links"].items() if not a["gone"]), None)


# --- lines ------------------------------------------------------------------------------------------------------------


def device(place, region):
    """All lines to one place end at the same machine, so they fit into one bundle."""
    n, out = int(hashlib.sha256(f"{place} {region}".encode()).hexdigest(), 16), ""
    for _ in range(13):
        n, k = divmod(n, 36)
        out += LETTERS[k]
    return f"{place}-{out}"


def machine(x):
    d = device(x["data"]["location"], x["region"])
    return {"awsDevice": d, "awsDeviceV2": d, "awsLogicalDeviceId": d}


def find(call, kind, id_):
    x = things(call, kind).get(id_)
    if x is None:
        no(f"Could not find {'Lag' if kind == 'bundle' else 'Connection'} with ID {id_}")
    return x


def carrier(call, id_):
    """The line or bundle that something shall run on."""
    x = find(call, "bundle" if id_.startswith("dxlag-") else "line", id_)
    if x["gone"]:
        no("The specified Connection ID is not available")
    return x


def is_bundle(x):
    return x["id"].startswith("dxlag-")


def mbps(speed):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([MG])bps", speed or "")
    return float(m[1]) * (1000 if m[2] == "G" else 1) if m else 0


def speed_of(call, x):
    d = x["data"]
    if is_bundle(x):
        return mbps(d["connectionsBandwidth"]) * max(1, len(alive(call, "line", lagId=x["id"])))
    return mbps(d["bandwidth"])


def riders(call, x):
    return alive(call, "interface", connectionId=x["id"])


def hosted(call, x):
    return [y for y in alive(call, "line") if y.get("on") == x["id"]]


def limits(call, x):
    """How much of the line is given away: routes and limited speeds."""
    d, on = x["data"], [y["data"] for y in riders(call, x)]
    size = SPEEDS[d["connectionsBandwidth"] if is_bundle(x) else d["bandwidth"]]
    slow = [i["rateLimit"] for i in on if i.get("rateLimit")]
    out = {"rateLimiterStatus": {"maxAllowed": 10, "inUse": len(slow), "remaining": 10 - len(slow)}}
    total = sum(map(mbps, slow))
    out["rateLimiterStatus"]["totalBandwidth"] = f"{total / 1000:g}Gbps" if total >= 1000 else f"{total:g}Mbps"
    for v in ("Ipv4", "Ipv6"):
        out["prefixPoolSize" + v] = size
        out["prefixPoolUnallocatedCount" + v] = size - sum(i.get("prefixPoolAllocatedCount" + v, 0) for i in on)
    return out


def keys_of(x):
    return [
        {**k["key"], "state": "associated" if since(k["born"]) > WAIT else "associating"} for k in x.get("keys") or []
    ]


def secret_line(x, bundle=None):
    """What a line says about MACsec. In a bundle, the keys are those of the bundle."""
    keys = keys_of(bundle or x)
    up = any(k["state"] == "associated" for k in keys)
    return {"macSecKeys": keys, "portEncryptionStatus": "Encryption Up" if up else "Encryption Down"}


def line(call, x):
    out = {
        "ownerAccount": ACCOUNT,
        "connectionId": x["id"],
        "connectionState": stage(x, "pending" if x.get("on") else "requested"),
        "region": x["region"],
        "jumboFrameCapable": True,
        "hasLogicalRedundancy": "yes",
        "macSecCapable": False,
        **machine(x),
        **deepcopy(x["data"]),
        "tags": deepcopy(x["tags"]),
    }
    if not x.get("on"):
        out |= {**limits(call, x), **secret_line(x, things(call, "bundle").get(x["data"].get("lagId")))}
    return out


def speed(value, allowed):
    if value not in allowed:
        no(f"Bandwidth {value} is not supported.")  # words not checked
    return value


def new_line(call, name, place, bandwidth, **more):
    p = call.params
    secret = bool(p.get("requestMACSec"))
    return make(
        call,
        "line",
        short("dxcon"),
        more.pop("tags", None),
        connectionName=name,
        location=place,
        bandwidth=speed(bandwidth, SPEEDS),
        providerName=p.get("providerName"),
        billingMode=p.get("billingMode") or "PayAsYouGo",
        macSecCapable=secret,
        encryptionMode="should_encrypt" if secret else "no_encrypt",
        **more,
    )


@instead("CreateConnection")
def create_line(call):
    p, bundle = call.params, None
    if p.get("lagId"):
        bundle = find(call, "bundle", p["lagId"])
        fits(call, {"location": p["location"], "bandwidth": p["bandwidth"]}, bundle)
    x = new_line(call, p["connectionName"], p["location"], p["bandwidth"], tags=p.get("tags"))
    if bundle:
        x["data"]["lagId"] = bundle["id"]
    return line(call, x)


@instead("DescribeConnections")
def describe_lines(call):
    id_ = call.params.get("connectionId")
    if id_:  # a line for another account is found too: this one has to confirm it
        return {"connections": [line(call, find(call, "line", id_))]}
    own = [x for x in things(call, "line").values() if x["data"].get("ownerAccount", ACCOUNT) == ACCOUNT]
    return listed(call, "connections", [line(call, x) for x in own])


@instead("UpdateConnection")
def update_line(call):
    p, x = call.params, find(call, "line", call.params["connectionId"])
    x["data"] |= pick(p, "connectionName", "encryptionMode")
    return line(call, x)


@instead("UpdateConnectionsBillingMode")
def pay_lines(call):
    found = [find(call, "line", i) for i in call.params["connectionIds"]]
    for x in found:
        x["data"]["billingMode"] = call.params["billingMode"]
    return {"connections": [line(call, x) for x in found]}


@instead("DeleteConnection")
def delete_line(call):
    x = find(call, "line", call.params["connectionId"])
    if x["gone"]:
        return line(call, x)
    if riders(call, x) or hosted(call, x):
        # words not checked
        no(f"Connection {x['id']} cannot be deleted until its Virtual Interfaces and hosted connections are deleted.")
    enough(call, x, x["data"].get("lagId"))
    x["gone"] = now()
    x["data"].pop("lagId", None)
    return line(call, x)


@instead("AllocateHostedConnection")
def host_line(call):
    p, on = call.params, carrier(call, call.params["connectionId"])
    if any(y["data"]["vlan"] == p["vlan"] for y in [*hosted(call, on), *riders(call, on)]):
        no(f"Vlan {p['vlan']} is already in use")
    x = make(
        call,
        "line",
        short("dxcon"),
        p.get("tags"),
        connectionName=p["connectionName"],
        ownerAccount=p["ownerAccount"],
        partnerName=on["data"].get("providerName") or on["data"]["location"],
        location=on["data"]["location"],
        bandwidth=speed(p["bandwidth"], HOSTED),
        vlan=p["vlan"],
    )
    x["on"], x["held"] = on["id"], "ordering"
    return line(call, x)


@instead("DescribeHostedConnections")
def hosted_lines(call):
    on = call.params["connectionId"]
    if on not in things(call, "bundle" if on.startswith("dxlag-") else "line"):
        no(f"{ACCOUNT} DescribeHostedConnections failed for connection {on} doesn't exist.")
    found = [line(call, x) for x in things(call, "line").values() if x.get("on") == on]
    return listed(call, "connections", found)


@instead("AssociateHostedConnection")
def move_hosted(call):
    x, to = find(call, "line", call.params["connectionId"]), carrier(call, call.params["parentConnectionId"])
    if not x.get("on"):
        no(f"Connection {x['id']} is not a hosted connection.")  # words not checked
    if any(y["data"]["vlan"] == x["data"]["vlan"] for y in hosted(call, to) if y is not x):
        no(f"Vlan {x['data']['vlan']} is already in use")
    x["on"] = to["id"]
    return line(call, x)


@instead("ConfirmConnection")
def confirm_line(call):
    x = find(call, "line", call.params["connectionId"])
    if x["held"] != "ordering":
        no(f"ConfirmConnection failed. {x['id']} is in state {line(call, x)['connectionState']}")
    x["held"], x["born"] = None, now()
    return {"connectionState": "pending"}


# --- bundles ----------------------------------------------------------------------------------------------------------


def bundle(call, x):
    lines = alive(call, "line", lagId=x["id"])
    out = {
        "ownerAccount": ACCOUNT,
        "lagId": x["id"],
        "lagState": stage(x),
        "region": x["region"],
        "numberOfConnections": len(lines),
        "connections": [line(call, y) for y in lines],
        "allowsHostedConnections": bool(hosted(call, x)),
        "jumboFrameCapable": True,
        "hasLogicalRedundancy": "yes",
        **machine(x),
        **limits(call, x),
        **deepcopy(x["data"]),
        "macSecKeys": keys_of(x),
        "tags": deepcopy(x["tags"]),
    }
    return out


def fits(call, new, to, count=1):
    """new: the place and speed of a line that joins."""
    d = to["data"]
    if to["gone"]:
        no(f"Could not find Lag with ID {to['id']}")
    if new["bandwidth"] != d["connectionsBandwidth"]:
        no("The bandwidth of the connection does not match the bandwidth of the lag.")  # words not checked
    if new["location"] != d["location"]:
        no("The connection and the lag are not at the same location.")  # words not checked
    most = 2 if mbps(d["connectionsBandwidth"]) >= 100000 else 4
    if len(alive(call, "line", lagId=to["id"])) + count > most:
        no(f"Maximum number of connections per lag is limited to {most}.")  # words not checked


def enough(call, x, lag):
    """A bundle must keep as many lines as it says it needs."""
    home = things(call, "bundle").get(lag)
    if home and len(alive(call, "line", lagId=lag)) - 1 < home["data"]["minimumLinks"]:
        no(f"Lag {lag} must have at least {home['data']['minimumLinks']} connections.")  # words not checked


def join(call, x, to):
    """A line brings along what runs on it."""
    for y in [*riders(call, x), *hosted(call, x)]:
        if y["id"].startswith("dxvif-"):
            free(call, to, y["data"]["vlan"])
            y["data"]["connectionId"] = to["id"]
        else:
            y["on"] = to["id"]
    x["data"]["lagId"], x["born"], x["keys"] = to["id"], now(), []


@instead("CreateLag")
def create_bundle(call):
    p, first = call.params, None
    if p.get("connectionId"):
        first = carrier(call, p["connectionId"])
        if first["data"]["macSecCapable"] != bool(p.get("requestMACSec")):
            no(f"Connection {first['id']} and lag should be requested MacSec at the same time")
        enough(call, first, first["data"].get("lagId"))
    secret = bool(p.get("requestMACSec"))
    x = make(
        call,
        "bundle",
        short("dxlag"),
        p.get("tags"),
        lagName=p["lagName"],
        location=p["location"],
        connectionsBandwidth=speed(p["connectionsBandwidth"], SPEEDS),
        minimumLinks=0,
        providerName=p.get("providerName"),
        billingMode=p.get("billingMode") or "PayAsYouGo",
        macSecCapable=secret,
        encryptionMode="should_encrypt" if secret else "no_encrypt",
    )
    try:
        fits(
            call, first["data"] if first else {**p, "bandwidth": p["connectionsBandwidth"]}, x, p["numberOfConnections"]
        )
    except Refuse:
        del things(call, "bundle")[x["id"]]
        raise
    if first:
        join(call, first, x)
    for n in range(1, p["numberOfConnections"] + (0 if first else 1)):
        name = f"Requested Connection {n} for Lag {x['id']}"
        new_line(call, name, p["location"], p["connectionsBandwidth"], tags=p.get("childConnectionTags"), lagId=x["id"])
    return bundle(call, x)


@instead("DescribeLags")
def describe_bundles(call):
    id_ = call.params.get("lagId")
    found = [find(call, "bundle", id_)] if id_ else things(call, "bundle").values()
    return listed(call, "lags", [bundle(call, x) for x in found])


@instead("UpdateLag")
def update_bundle(call):
    p, x = call.params, find(call, "bundle", call.params["lagId"])
    if (p.get("minimumLinks") or 0) > len(alive(call, "line", lagId=x["id"])):
        no("The minimum number of links is higher than the number of connections in the lag.")  # words not checked
    x["data"] |= pick(p, "lagName", "minimumLinks", "encryptionMode")
    for y in alive(call, "line", lagId=x["id"]):
        y["data"] |= pick(p, "encryptionMode")
    return bundle(call, x)


@instead("DeleteLag")
def delete_bundle(call):
    x = find(call, "bundle", call.params["lagId"])
    if alive(call, "line", lagId=x["id"]):
        no(f"Lag {x['id']} cannot be deleted until its bundled Connections are disassociated or deleted.")
    if riders(call, x) or hosted(call, x):
        # words not checked
        no(f"Lag {x['id']} cannot be deleted until its Virtual Interfaces and hosted connections are deleted.")
    x["gone"] = x["gone"] or now()
    return bundle(call, x)


@instead("AssociateConnectionWithLag")
def join_bundle(call):
    x, to = carrier(call, call.params["connectionId"]), find(call, "bundle", call.params["lagId"])
    if x["data"].get("lagId") == to["id"]:
        return line(call, x)
    if x.get("on"):
        no(f"Connection {x['id']} is a hosted connection.")  # words not checked
    fits(call, x["data"], to)
    if x["data"]["macSecCapable"] != to["data"]["macSecCapable"]:
        no(f"Connection {x['id']} and lag {to['id']} should be requested MacSec at the same time")
    enough(call, x, x["data"].get("lagId"))
    join(call, x, to)
    return line(call, x)


@instead("DisassociateConnectionFromLag")
def leave_bundle(call):
    p = call.params
    x, home = things(call, "line").get(p["connectionId"]), things(call, "bundle").get(p["lagId"])
    if x is None or x["gone"]:
        no("Connection does not exist")
    if home is None or home["gone"]:
        no("Lag does not exist")
    if x["data"].get("lagId") != home["id"]:
        no(f"Connection {x['id']} is not associated with Lag {home['id']}.")  # words not checked
    enough(call, x, home["id"])
    del x["data"]["lagId"]
    x["born"] = now()
    return line(call, x)


# --- keys that lock a line (MACsec) -----------------------------------------------------------------------------------


@instead("AssociateMacSecKey")
def add_key(call):
    p, x = call.params, carrier(call, call.params["connectionId"])
    if not x["data"].get("macSecCapable"):
        no(f"Connection {x['id']} does not support MACsec.")  # words not checked
    pair, arn = (p.get("ckn"), p.get("cak")), p.get("secretARN")
    if bool(arn) == any(pair) or any(pair) and not all(pair):
        no("Specify either the secretARN or both ckn and cak.")  # words not checked
    if arn:
        known = backend("secretsmanager", call.region).secrets.values()
        if not any(getattr(s, "arn", None) == arn for s in known):
            no(f"The secret {arn} does not exist.")  # words not checked
    else:
        name = f"directconnect!prod/{call.region}/directconnect/{pair[0]}-{secrets.token_hex(3)}"
        arn = f"arn:aws:secretsmanager:{call.region}:{ACCOUNT}:secret:{name}"
    if any(k["key"]["secretARN"] == arn or pair[0] and k["key"]["ckn"] == pair[0] for k in x.get("keys") or []):
        no("The key is already associated with the connection.")  # words not checked
    key = {"secretARN": arn, "ckn": pair[0] or hashlib.sha256(arn.encode()).hexdigest()}
    key["startOn"] = f"{now():%a %b %d %H:%M:%S} UTC {now():%Y}"  # form not checked
    x.setdefault("keys", []).append({"key": key, "born": now()})
    return {"connectionId": x["id"], "macSecKeys": keys_of(x)}


@instead("DisassociateMacSecKey")
def remove_key(call):
    p, x = call.params, carrier(call, call.params["connectionId"])
    left = [k for k in x.get("keys") or [] if k["key"]["secretARN"] != p["secretARN"]]
    old = [k["key"] for k in x.get("keys") or [] if k not in left]
    if not old:
        no(f"The key {p['secretARN']} is not associated with {x['id']}.")  # words not checked
    x["keys"] = left
    return {"connectionId": x["id"], "macSecKeys": [{**old[0], "state": "disassociating"}]}


# --- virtual interfaces -----------------------------------------------------------------------------------------------


def find_interface(call, id_=None):
    id_ = id_ or call.params["virtualInterfaceId"]
    x = things(call, "interface").get(id_)
    if x is None or x["gone"]:
        no(f"Virtual Interface with ID {id_} does not exist")  # words not checked
    return x


def free(call, on, vlan):
    """Two things on one line cannot have the same number."""
    if not 1 <= vlan <= 4094:
        no(f"Vlan {vlan} must have value between 1 and 4094")  # words not checked
    if any(y["data"]["vlan"] == vlan for y in [*riders(call, on), *hosted(call, on)]):
        no(f"Vlan {vlan} is already in use")


def number(asked):
    """The number of the other side. The old field cannot hold the long ones."""
    n = asked.get("asnLong") or asked.get("asn") or 0
    if n < 1:
        no("BGP ASN must have value greater than or equal to 1")
    if n > 4294967294:
        no("BGP ASN must have value less than or equal to 4294967294")  # words not checked
    return {"asn": n if asked.get("asn") or n < 65536 else 0, "asnLong": n}


def addresses(asked, public):
    """Both ends of the link. What is not asked for, AWS chooses."""
    family = asked.get("addressFamily") or "ipv4"
    own, far = asked.get("amazonAddress"), asked.get("customerAddress")
    if family == "ipv6":
        net = f"2600:1f{random.randrange(16, 32):x}:{random.randrange(4096, 65536):x}:{random.randrange(4096, 65536):x}"
        own, far = f"{net}::1/125", f"{net}::2/125"
    elif public and not (own and far):
        no("Public virtual interfaces need an Amazon address and a customer address.")  # words not checked
    elif not own or not far:
        given = own or far or f"169.254.{random.randrange(6, 250)}.{random.randrange(0, 63) * 4 + 1}/30"
        try:
            here = ipaddress.ip_interface(given)
            others = [f"{h}/{here.network.prefixlen}" for h in list(here.network.hosts())[:3] if h != here.ip]
        except ValueError:
            no(f"Invalid address: {given}")  # words not checked
        own, far = (own or (given if not far else others[0])), (far or others[0])
    return {"addressFamily": family, "amazonAddress": own, "customerAddress": far}


def peer(asked, public):
    key = asked.get("authKey") or "0x" + "".join(random.choices(string.ascii_letters + string.digits, k=22))
    if not 6 <= len(key) <= 80:
        no("BGP auth key must have between 6 and 80 characters.")  # words not checked
    x = {"id": short("dxpeer"), "born": now(), "gone": None, "held": None, "public": public}
    return x | {"data": {**number(asked), "authKey": key, **addresses(asked, public)}}


def show_peer(call, x, parent):
    state = stage(x, "verifying" if x["public"] else "pending")
    where = machine(parent)
    where.pop("awsDevice")
    return {
        "bgpPeerId": x["id"],
        **x["data"],
        "bgpPeerState": state,
        "bgpStatus": "up" if state == "available" else "down",
        **where,
    }


def paper(x, peers):
    """The settings for the router of the customer, as XML."""
    d, out = x["data"], [f'<?xml version="1.0" encoding="UTF-8"?>\n<logical_connection id="{x["id"]}">']
    out.append(f"  <vlan>{d['vlan']}</vlan>")
    for p in peers:
        six = "ipv6_" if p["data"]["addressFamily"] == "ipv6" else ""
        out.append(f"  <{six}customer_address>{p['data']['customerAddress']}</{six}customer_address>")
        out.append(f"  <{six}amazon_address>{p['data']['amazonAddress']}</{six}amazon_address>")
        out.append(f"  <{six}bgp_asn>{p['data']['asnLong']}</{six}bgp_asn>")
        out.append(f"  <{six}bgp_auth_key>{escape(p['data']['authKey'])}</{six}bgp_auth_key>")
    out.append(f"  <amazon_bgp_asn>{d['amazonSideAsn']}</amazon_bgp_asn>")
    out.append(f"  <connection_type>{d['virtualInterfaceType']}</connection_type>\n</logical_connection>\n")
    return "\n".join(out)


def peers_of(x):
    x["peers"] = [p for p in x["peers"] if not p["gone"] or since(p["gone"]) <= WAIT]
    return x["peers"]


def interface(call, x):
    peers = peers_of(x)
    where = machine(x)
    where.pop("awsDevice")
    return {
        "virtualInterfaceId": x["id"],
        "virtualInterfaceState": stage(x, "verifying" if x["data"]["virtualInterfaceType"] == "public" else "pending"),
        "region": x["region"],
        "virtualGatewayId": "",
        "directConnectGatewayId": "",
        "jumboFrameCapable": True,
        "routeFilterPrefixes": [],
        **peers[0]["data"],
        **where,
        **deepcopy(x["data"]),
        "customerRouterConfig": paper(x, peers),
        "bgpPeers": [show_peer(call, p, x) for p in peers],
        "tags": deepcopy(x["tags"]),
    }


def goes_to(call, kind, asked, but=None):
    """The gateway behind an interface, and the number of its side."""
    vgw, gate = asked.get("virtualGatewayId"), asked.get("directConnectGatewayId")
    if kind == "public":
        return {"amazonSideAsn": 7224}
    if bool(vgw) == bool(gate) or kind == "transit" and vgw:
        no("Specify one gateway: a Virtual Gateway or a Direct Connect Gateway.")  # words not checked
    if vgw:
        x = of_ec2(vgw)[1]
        if x is None:
            no(f"The VirtualGateway {vgw} does not exist.")
        return {"virtualGatewayId": vgw, "amazonSideAsn": x["data"]["AmazonSideAsn"]}
    x = find_gateway(call, gate)
    others = [y for y in everywhere("interface") if y["data"].get("directConnectGatewayId") == gate and y is not but]
    if len(others) >= 30:
        no("The Direct Connect Gateway has 30 virtual interfaces.", "LimitExceededException")  # words not checked
    wrong = "private" if kind == "transit" else "transit"
    ways = {"virtualPrivateGateway": "private", "transitGateway": "transit", "coreNetwork": "transit"}
    used = [y["data"]["virtualInterfaceType"] for y in others]
    used += [ways[a["other"]["type"]] for a in alive(call, "association", directConnectGatewayId=gate)]
    if wrong in used:
        # words not checked
        no(
            f"Direct Connect Gateway {gate} is used for {wrong} connectivity. It cannot have a {kind} virtual interface."
        )
    return {"directConnectGatewayId": gate, "amazonSideAsn": x["data"]["amazonSideAsn"]}


def shares(call, x, on, asked):
    """How many routes and how much speed of the line this interface gets."""
    kind, new = x["data"]["virtualInterfaceType"], {}
    for v in ("Ipv4", "Ipv6") if kind != "public" else ():
        name = "prefixPoolAllocatedCount" + v
        old = x["data"].get(name, 0)
        n = asked.get(name) if asked.get(name) is not None else old or 100
        if n > 1000 or not on.get("on") and n - old > limits(call, on)["prefixPoolUnallocatedCount" + v]:
            no("The prefix pool allocation is too high.", "LimitExceededException")  # words not checked
        new[name] = n
    rate = asked.get("rateLimit")
    if rate:
        if on.get("on"):
            no("Rate limiters are not supported on hosted connections.")  # words not checked
        if not 50 <= mbps(rate) <= speed_of(call, on):
            no(f"The rate limit {rate} is not supported.")  # words not checked
        if not x["data"].get("rateLimit") and not limits(call, on)["rateLimiterStatus"]["remaining"]:
            no("Maximum number of rate limiters is limited to 10.", "LimitExceededException")  # words not checked
        new["rateLimit"] = rate
    return new


def size(kind, mtu):
    allowed = {"private": (1500, 8500, 9001), "transit": (1500, 8500)}[kind]
    if mtu not in allowed:
        no(f"MTU {mtu} is not supported.")  # words not checked
    return mtu


def new_interface(kind, call):
    p = call.params
    owner = p.get("ownerAccount")
    if owner == ACCOUNT:
        no("Cannot allocate VirtualInterface for the connection owner.")
    asked = next(v for k, v in p.items() if k.startswith("new"))
    on = carrier(call, p["connectionId"])
    free(call, on, asked["vlan"])
    there = [y["data"]["virtualInterfaceType"] for y in riders(call, on)]
    if len(there) >= (1 if on.get("on") else 51) or kind == "transit" and there.count("transit") >= 4:
        no(f"Maximum number of virtual interfaces on {on['id']} is reached.", "LimitExceededException")
    first = peer(asked, kind == "public")
    data = {
        "ownerAccount": owner or ACCOUNT,
        "location": on["data"]["location"],
        "connectionId": on["id"],
        "virtualInterfaceType": kind,
        "virtualInterfaceName": asked["virtualInterfaceName"],
        "vlan": asked["vlan"],
        **({"amazonSideAsn": 7224} if owner else goes_to(call, kind, asked)),
    }
    if kind == "public":
        data["routeFilterPrefixes"] = deepcopy(asked.get("routeFilterPrefixes") or [])
    else:
        data["mtu"] = size(kind, asked.get("mtu") or 1500)
        data["siteLinkEnabled"] = bool(asked.get("enableSiteLink"))
    data |= shares(call, {"data": data}, on, asked)
    x = make(call, "interface", short("dxvif"), asked.get("tags"), **data)
    x["peers"], x["held"] = [first], "confirming" if owner else None
    return interface(call, x)


@instead("CreatePrivateVirtualInterface", "AllocatePrivateVirtualInterface")
def create_private(call):
    return new_interface("private", call)


@instead("CreatePublicVirtualInterface", "AllocatePublicVirtualInterface")
def create_public(call):
    return new_interface("public", call)


@instead("CreateTransitVirtualInterface", "AllocateTransitVirtualInterface")
def create_transit(call):
    return {"virtualInterface": new_interface("transit", call)}


@instead("ConfirmPrivateVirtualInterface", "ConfirmPublicVirtualInterface", "ConfirmTransitVirtualInterface")
def confirm_interface(call):
    x, kind = find_interface(call), call.operation[7:].split("Virtual")[0].lower()
    if x["held"] != "confirming" or x["data"]["virtualInterfaceType"] != kind:
        # words not checked
        no(f"{call.operation} failed. {x['id']} is in state {interface(call, x)['virtualInterfaceState']}")
    x["data"] |= goes_to(call, kind, call.params, x)
    x["held"], x["born"] = None, now()
    for p in x["peers"]:
        p["born"] = now()
    return {"virtualInterfaceState": interface(call, x)["virtualInterfaceState"]}


@instead("DescribeVirtualInterfaces")
def describe_interfaces(call):
    id_, on = call.params.get("virtualInterfaceId"), call.params.get("connectionId")
    found = [
        interface(call, x)
        for x in things(call, "interface").values()
        if id_ in (None, "", x["id"]) and on in (None, "", x["data"]["connectionId"])
    ]
    return listed(call, "virtualInterfaces", found)


@instead("UpdateVirtualInterfaceAttributes")
def update_interface(call):
    p, x = call.params, find_interface(call)
    kind, d = x["data"]["virtualInterfaceType"], x["data"]
    if kind == "public" and (p.get("mtu") or p.get("enableSiteLink") is not None):
        no("Public virtual interfaces have no MTU and no SiteLink.")  # words not checked
    new = shares(call, x, carrier(call, d["connectionId"]), p)
    if p.get("mtu"):
        new["mtu"] = size(kind, p["mtu"])
    if p.get("enableSiteLink") is not None:
        new["siteLinkEnabled"] = p["enableSiteLink"]
    d |= new | pick(p, "virtualInterfaceName")
    return interface(call, x)


@instead("AssociateVirtualInterface")
def move_interface(call):
    x, to = find_interface(call), carrier(call, call.params["connectionId"])
    if to["id"] != x["data"]["connectionId"]:
        free(call, to, x["data"]["vlan"])
    x["data"] |= {"connectionId": to["id"], "location": to["data"]["location"]}
    return interface(call, x)


@instead("DeleteVirtualInterface")
def delete_interface(call):
    x = find_interface(call)
    x["gone"] = now()
    return {"virtualInterfaceState": "deleting"}


@instead("CreateBGPPeer")
def create_peer(call):
    x, asked = find_interface(call), call.params.get("newBGPPeer") or {}
    new = peer(asked, x["data"]["virtualInterfaceType"] == "public")
    there = [p["data"] for p in peers_of(x) if not p["gone"]]
    same = [d for d in there if d["addressFamily"] == new["data"]["addressFamily"]]
    if len(same) > 1 or any(d["customerAddress"] == new["data"]["customerAddress"] for d in same):
        # words not checked
        no(f"A BGP peer for {new['data']['addressFamily']} already exists on {x['id']}.")
    x["peers"].append(new)
    return {"virtualInterface": interface(call, x)}


@instead("DeleteBGPPeer")
def delete_peer(call):
    p, x = call.params, find_interface(call)
    there = [y for y in peers_of(x) if not y["gone"]]
    asn = p.get("asnLong") or p.get("asn")
    found = [
        y
        for y in there
        if p.get("bgpPeerId") in (None, "", y["id"])
        and asn in (None, 0, y["data"]["asnLong"])
        and p.get("customerAddress") in (None, "", y["data"]["customerAddress"])
    ]
    if not found:
        no("The BGP Peer does not exist.")  # words not checked
    if len(there) == 1:
        no("The last BGP Peer on a Virtual Interface cannot be deleted")
    found[0]["gone"] = now()
    return {"virtualInterface": interface(call, x)}


# --- gateways ---------------------------------------------------------------------------------------------------------


def find_gateway(call, id_=None):
    id_ = id_ or call.params["directConnectGatewayId"]
    x = things(call, "gateway").get(id_)
    if x is None or x["gone"]:
        no(f"Direct Connect Gateway {id_} does not exist.")  # words not checked
    return x


def behind(id_):
    return [y for y in everywhere("interface") if y["data"].get("directConnectGatewayId") == id_]


def gateway(x):
    routes = [y["data"].get("prefixPoolAllocatedCount" + v, 0) for y in behind(x["id"]) for v in ("Ipv4", "Ipv6")]
    return {
        "directConnectGatewayId": x["id"],
        "ownerAccount": ACCOUNT,
        "directConnectGatewayState": stage(x),
        "totalPrefixPoolAllocations": sum(routes),
        **x["data"],
        "tags": deepcopy(x["tags"]),
    }


@instead("CreateDirectConnectGateway")
def create_gateway(call):
    p = call.params
    asn = p.get("amazonSideAsn") or 64512
    if not (64512 <= asn <= 65534 or 4200000000 <= asn <= 4294967294):
        no(f"Amazon side ASN {asn} is not a private ASN.")  # words not checked
    name = p["directConnectGatewayName"]
    x = make(call, "gateway", uid(), p.get("tags"), directConnectGatewayName=name, amazonSideAsn=asn)
    return {"directConnectGateway": gateway(x)}


@instead("DescribeDirectConnectGateways")
def describe_gateways(call):
    id_ = call.params.get("directConnectGatewayId")
    found = [gateway(x) for x in things(call, "gateway").values() if id_ in (None, "", x["id"])]
    return listed(call, "directConnectGateways", found)


@instead("UpdateDirectConnectGateway")
def update_gateway(call):
    x = find_gateway(call)
    x["data"]["directConnectGatewayName"] = call.params["newDirectConnectGatewayName"]
    return {"directConnectGateway": gateway(x)}


@instead("DeleteDirectConnectGateway")
def delete_gateway(call):
    x = find_gateway(call)
    if behind(x["id"]) or alive(call, "association", directConnectGatewayId=x["id"]):
        # words not checked
        no(f"Direct Connect Gateway {x['id']} has non-deleted virtual interfaces or associations.")
    x["gone"] = now()
    return {"directConnectGateway": gateway(x)}


@instead("DescribeDirectConnectGatewayAttachments")
def attachments(call):
    gate, id_ = call.params.get("directConnectGatewayId"), call.params.get("virtualInterfaceId")
    if not gate and not id_:
        no("Specify a Direct Connect Gateway, a Virtual Interface or both.")  # words not checked
    found = [
        {
            "directConnectGatewayId": x["data"]["directConnectGatewayId"],
            "virtualInterfaceId": x["id"],
            "virtualInterfaceRegion": x["region"],
            "virtualInterfaceOwnerAccount": x["data"]["ownerAccount"],
            "attachmentState": "attached" if since(x["born"]) > WAIT else "attaching",
            "attachmentType": x["data"]["virtualInterfaceType"].capitalize() + "VirtualInterface",
        }
        for x in everywhere("interface")
        if x["data"].get("directConnectGatewayId") and gate in (None, "", x["data"]["directConnectGatewayId"])
        if id_ in (None, "", x["id"])
    ]
    return listed(call, "directConnectGatewayAttachments", found)


# --- gateways of networks behind a gateway ----------------------------------------------------------------------------


def association(x):
    state = {"pending": "associating", "available": "associated", "deleting": "disassociating"}
    word, other = state.get(stage(x), "disassociated"), x["other"]
    if word == "associated" and x.get("changed") and since(x["changed"]) <= WAIT:
        word = "updating"
    out = {
        "associationId": x["id"],
        "directConnectGatewayId": x["data"]["directConnectGatewayId"],
        "directConnectGatewayOwnerAccount": ACCOUNT,
        "associationState": word,
        "allowedPrefixesToDirectConnectGateway": [{"cidr": c} for c in x["prefixes"]],
    }
    if other["type"] == "coreNetwork":
        core = {"id": other["id"], "ownerAccount": ACCOUNT, "attachmentId": x["link"]}
        return {**out, "associatedCoreNetwork": core}
    if other["type"] == "virtualPrivateGateway":
        out["virtualGatewayId"], out["virtualGatewayRegion"] = other["id"], other["region"]
        out["virtualGatewayOwnerAccount"] = other["ownerAccount"]
    return {**out, "associatedGateway": dict(other)}


def cidrs(asked):
    found = [r["cidr"] for r in asked or []]
    for c in found:
        try:
            ipaddress.ip_network(c)
        except ValueError:
            no(f"Invalid CIDR: {c}")  # words not checked
    return found


def other_side(id_):
    """What the program calls gatewayId: a virtual private gateway or a transit gateway."""
    ec2, x = of_ec2(id_ or "")
    transit = str(id_).startswith("tgw-")
    if x is None or not str(id_).startswith(("tgw-", "vgw-")):
        no(f"The {'Transit Gateway' if transit else 'VirtualGateway'} {id_} does not exist.")
    kind = "transitGateway" if transit else "virtualPrivateGateway"
    return ec2, x, {"id": id_, "type": kind, "ownerAccount": ACCOUNT, "region": ec2.region}


def overlap(call, gate, prefixes, but=None):
    """Two transit gateways must not promise the same addresses."""
    nets = [ipaddress.ip_network(c) for c in prefixes]
    for y in alive(call, "association", directConnectGatewayId=gate):
        if y is but or y["other"]["type"] != "transitGateway":
            continue
        for old in map(ipaddress.ip_network, y["prefixes"]):
            if any(n.version == old.version and n.overlaps(old) for n in nets):
                # words not checked
                no("The allowed routes overlap one or more existing allowed routes on the Direct Connect Gateway.")


def usable(call, gate, kind, id_):
    """A gateway serves private interfaces or transit interfaces, never both."""
    there = alive(call, "association", directConnectGatewayId=gate["id"])
    if any(y["other"]["id"] == id_ for y in there):
        no(f"Direct Connect Gateway {gate['id']} is already associated with {id_}.")  # words not checked
    private = kind == "virtualPrivateGateway"
    used = {y["other"]["type"] == "virtualPrivateGateway" for y in there}
    used |= {y["data"]["virtualInterfaceType"] == "private" for y in behind(gate["id"])}
    if (not private) in used:
        what = "a virtual interface or gateway of another type"
        no(f"Direct Connect Gateway {gate['id']} is already used by {what}.")  # words not checked
    if sum(y["other"]["type"] == kind for y in there) >= {"virtualPrivateGateway": 20, "transitGateway": 6}.get(
        kind, 1
    ):
        no(f"Direct Connect Gateway {gate['id']} has too many associations.")  # words not checked


def associate(call, id_, asked):
    gate = find_gateway(call)
    ec2, x, other = other_side(id_)
    prefixes = cidrs(asked)
    usable(call, gate, other["type"], id_)
    if other["type"] == "transitGateway":
        if not prefixes:
            no("Allowed prefixes are required for a Transit Gateway.")  # words not checked
        if x["data"]["Options"]["AmazonSideAsn"] == gate["data"]["amazonSideAsn"]:
            # words not checked
            no("The ASN of the Transit Gateway and the ASN of the Direct Connect Gateway must be different.")
        overlap(call, gate["id"], prefixes)
        link = attach(ec2, id_, "direct-connect-gateway", gate["id"])["id"]
    else:
        if any(a["other"]["id"] == id_ for a in alive(call, "association")):
            # words not checked
            no(f"The VirtualGateway {id_} is already associated with a Direct Connect Gateway.")
        vpc, link = vpc_of(x), None
        if not vpc:
            no(f"The VirtualGateway {id_} is not attached to a VPC.")  # words not checked
        own = backend("ec2", ec2.region).get_vpc(vpc).get_cidr_block_association_set()
        prefixes = prefixes or [b["cidr_block"] for b in own]
    y = make(call, "association", uid(), directConnectGatewayId=gate["id"])
    y |= {"other": other, "prefixes": prefixes, "link": link}
    return y


def join_core(call, gate_id, core, attachment):
    """Cloud WAN takes a gateway too, see wan.py. Such an association is made and deleted there."""
    gate = find_gateway(call, gate_id)
    usable(call, gate, "coreNetwork", core)
    if alive(call, "association", directConnectGatewayId=gate_id):
        no(f"Direct Connect Gateway {gate_id} already has associations.")  # words not checked
    y = make(call, "association", uid(), directConnectGatewayId=gate_id)
    y |= {"other": {"id": core, "type": "coreNetwork"}, "prefixes": [], "link": attachment}


def leave_core(call, attachment):
    for y in things(call, "association").values():
        if y["link"] == attachment:
            y["gone"] = y["gone"] or now()


def find_association(call):
    p, id_ = call.params, call.params.get("associationId")
    for x in things(call, "association").values():
        by_pair = x["data"]["directConnectGatewayId"] == p.get("directConnectGatewayId")
        if not x["gone"] and (x["id"] == id_ if id_ else by_pair and x["other"]["id"] == p.get("virtualGatewayId")):
            if x["other"]["type"] == "coreNetwork":
                no("The association belongs to a core network.")  # words not checked
            return x
    no("Direct Connect Gateway Association does not exist")


@instead("CreateDirectConnectGatewayAssociation")
def create_association(call):
    p = call.params
    id_ = p.get("gatewayId") or p.get("virtualGatewayId")
    x = associate(call, id_, p.get("addAllowedPrefixesToDirectConnectGateway"))
    return {"directConnectGatewayAssociation": association(x)}


@instead("DescribeDirectConnectGatewayAssociations")
def describe_associations(call):
    p = call.params
    other = p.get("associatedGatewayId") or p.get("virtualGatewayId")
    found = [
        association(x)
        for x in things(call, "association").values()
        if p.get("associationId") in (None, "", x["id"])
        and p.get("directConnectGatewayId") in (None, "", x["data"]["directConnectGatewayId"])
        and other in (None, "", x["other"]["id"])
    ]
    return listed(call, "directConnectGatewayAssociations", found)


@instead("UpdateDirectConnectGatewayAssociation")
def update_association(call):
    p, x = call.params, find_association(call)
    add = cidrs(p.get("addAllowedPrefixesToDirectConnectGateway"))
    remove = cidrs(p.get("removeAllowedPrefixesToDirectConnectGateway"))
    new = [c for c in x["prefixes"] if c not in remove] + [c for c in add if c not in x["prefixes"]]
    if x["other"]["type"] == "transitGateway":
        if not new:
            no("Allowed prefixes are required for a Transit Gateway.")  # words not checked
        overlap(call, x["data"]["directConnectGatewayId"], new, x)
    x["prefixes"], x["changed"] = new, now()
    return {"directConnectGatewayAssociation": association(x)}


@instead("DeleteDirectConnectGatewayAssociation")
def delete_association(call):
    x = find_association(call)
    x["gone"] = now()
    if x["link"]:
        ec2 = SimpleNamespace(service="ec2", region=x["other"]["region"], params={})
        if not LINK.shelf(ec2).get(x["link"], {"gone": True})["gone"]:
            unlink(ec2, x["link"])
    return {"directConnectGatewayAssociation": association(x)}


def proposal(call, x):
    d, now_there = x["data"], []
    for y in alive(call, "association", directConnectGatewayId=d["directConnectGatewayId"]):
        if y["other"]["id"] == x["other"]["id"]:
            now_there = y["prefixes"]
    return {
        "proposalId": x["id"],
        **d,
        "proposalState": "deleted" if x["gone"] else x["state"],
        "associatedGateway": dict(x["other"]),
        "existingAllowedPrefixesToDirectConnectGateway": [{"cidr": c} for c in now_there],
        "requestedAllowedPrefixesToDirectConnectGateway": [{"cidr": c} for c in x["prefixes"]],
    }


@instead("CreateDirectConnectGatewayAssociationProposal")
def propose(call):
    p, other = call.params, other_side(call.params["gatewayId"])[2]
    gate, owner = p["directConnectGatewayId"], p["directConnectGatewayOwnerAccount"]
    if owner == ACCOUNT:
        find_gateway(call)
    prefixes = cidrs(p.get("addAllowedPrefixesToDirectConnectGateway"))
    x = make(call, "proposal", uid(), directConnectGatewayId=gate, directConnectGatewayOwnerAccount=owner)
    x |= {"other": other, "prefixes": prefixes, "state": "requested"}
    return {"directConnectGatewayAssociationProposal": proposal(call, x)}


@instead("DescribeDirectConnectGatewayAssociationProposals")
def proposals(call):
    p = call.params
    found = [
        proposal(call, x)
        for x in things(call, "proposal").values()
        if p.get("proposalId") in (None, "", x["id"])
        and p.get("directConnectGatewayId") in (None, "", x["data"]["directConnectGatewayId"])
        and p.get("associatedGatewayId") in (None, "", x["other"]["id"])
    ]
    return listed(call, "directConnectGatewayAssociationProposals", found)


def find_proposal(call):
    x = things(call, "proposal").get(call.params["proposalId"])
    if x is None or x["gone"]:
        no(
            f"Direct Connect Gateway Association Proposal {call.params['proposalId']} is not found."
        )  # words not checked
    return x


@instead("AcceptDirectConnectGatewayAssociationProposal")
def accept_proposal(call):
    p, x = call.params, find_proposal(call)
    if x["state"] == "accepted":
        no("Direct Connect Gateway Association Proposal  has been accepted!")
    same = x["data"]["directConnectGatewayId"] == p["directConnectGatewayId"]
    if not same or x["other"]["ownerAccount"] != p["associatedGatewayOwnerAccount"]:
        no(f"Direct Connect Gateway Association Proposal {x['id']} is not found.")  # words not checked
    asked = p.get("overrideAllowedPrefixesToDirectConnectGateway") or [{"cidr": c} for c in x["prefixes"]]
    y = associate(call, x["other"]["id"], asked)
    x["state"] = "accepted"
    return {"directConnectGatewayAssociation": association(y)}


@instead("DeleteDirectConnectGatewayAssociationProposal")
def delete_proposal(call):
    x = find_proposal(call)
    x["gone"] = now()
    return {"directConnectGatewayAssociationProposal": proposal(call, x)}


# --- tags -------------------------------------------------------------------------------------------------------------


def with_tags(call, arn):
    m = re.fullmatch(r"arn:aws[\w-]*:directconnect:([\w-]*):(\d{12}):(dxcon|dxlag|dxvif|dx-gateway)/([\w-]+)", arn)
    if not m:
        no(f"Invalid ARN format: {arn}")
    kind = {"dxcon": "line", "dxlag": "bundle", "dxvif": "interface", "dx-gateway": "gateway"}[m[3]]
    x = SHELVES[SERVICE, "" if kind in WORLD else m[1], kind].get(m[4])
    if x is None or x["gone"]:
        no("Invalid ARN(s) or resource not found")
    return x


@instead("DescribeTags")
def describe_tags(call):
    found = [(a, with_tags(call, a)) for a in call.params["resourceArns"]]
    return {"resourceTags": [{"resourceArn": a, "tags": deepcopy(x["tags"])} for a, x in found]}


@instead("TagResource")
def tag(call):
    x, new = with_tags(call, call.params["resourceArn"]), tags_of(call.params["tags"])
    names = {t["key"] for t in new}
    x["tags"] = tags_of([t for t in x["tags"] if t["key"] not in names] + new)
    return {}


@instead("UntagResource")
def untag(call):
    x = with_tags(call, call.params["resourceArn"])
    x["tags"] = [t for t in x["tags"] if t["key"] not in call.params["tagKeys"]]
    return {}


# --- places, papers and tests -----------------------------------------------------------------------------------------


@instead("DescribeLocations")
def places(call):
    """The real ones of some regions. In the others there is an example, and any code is accepted for a line."""
    region = call.region
    known = PLACES.get(region) or [("Ex" + "".join(w[0] for w in region.split("-")).upper(), f"Example in {region}")]
    speeds = ["1G", "10G", "100G"]
    return {
        "locations": [
            {
                "locationCode": code,
                "locationName": name,
                "region": region,
                "availablePortSpeeds": speeds,
                "availableProviders": ["Equinix", "Lumen Technologies"],
                "availableMacSecPortSpeeds": speeds[1:],
            }
            for code, name in known
        ]
    }


@instead("DescribeVirtualGateways")
def private_gateways(call):
    state = lambda x: "available" if since(x["born"]) > WAIT else "pending"
    found = [x for x in SHELVES["ec2", call.region, "thing vgw"].values() if not x["gone"]]
    return {"virtualGateways": [{"virtualGatewayId": x["id"], "virtualGatewayState": state(x)} for x in found]}


@instead("DescribeCustomerMetadata")
def customer(call):
    return {"agreements": [], "nniPartnerType": "nonPartner"}


@instead("DescribeLoa", "DescribeConnectionLoa")
def letter(call):
    """The letter that lets a company plug in the cable: here an empty page."""
    x = carrier(call, call.params["connectionId"])
    x["data"]["loaIssueTime"] = now()
    text = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
    text += b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"
    loa = {"loaContent": text, "loaContentType": "application/pdf"}
    return loa if call.operation == "DescribeLoa" else {"loa": loa}


ROUTERS = {  # start of the identifier: (vendor, start of the software)
    "CiscoSystemsInc": ("Cisco Systems, Inc.", "IOS"),
    "JuniperNetworksInc": ("Juniper Networks, Inc.", "JunOS"),
    "PaloAltoNetworks": ("Palo Alto Networks", "PANOS"),
}


@instead("DescribeRouterConfiguration")
def router(call):
    """CiscoSystemsInc-2900SeriesRouters-IOS124: maker, machine and software."""
    x, id_ = find_interface(call), call.params.get("routerTypeIdentifier") or ""
    parts = id_.split("-", 2)
    if len(parts) != 3 or parts[0] not in ROUTERS:
        no(f"Router type identifier {id_} does not exist.")  # words not checked
    vendor, system = ROUTERS[parts[0]]
    platform = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", parts[1])
    sheet = f"customer-router-{vendor.split()[0].lower()}-generic.xslt"
    d, first = x["data"], peers_of(x)[0]["data"]
    far, own = ipaddress.ip_interface(first["customerAddress"]), first["amazonAddress"].split("/")[0]
    text = f"""! Amazon Web Services Direct Connect
! Direct Connect Virtual Interface ID: {x["id"]}
! Type of Interface: {d["virtualInterfaceType"].capitalize()}
interface GigabitEthernet0/1.{d["vlan"]}
 description "Direct Connect to your Amazon VPC or AWS Cloud"
 encapsulation dot1Q {d["vlan"]}
 ip address {far.ip} {far.netmask}
router bgp {first["asnLong"]}
 neighbor {own} remote-as {d["amazonSideAsn"]}
 neighbor {own} password {first["authKey"]}
"""
    return {
        "customerRouterConfig": text,
        "router": {
            "vendor": vendor,
            "platform": platform,
            "software": f"{system} {parts[2].removeprefix(system)}",
            "xsltTemplateName": sheet,
            "xsltTemplateNameForMacSec": "",
            "routerTypeIdentifier": id_,
        },
        "virtualInterfaceId": x["id"],
        "virtualInterfaceName": d["virtualInterfaceName"],
    }


def outage(x):
    minutes = (now() - x["startTime"]).total_seconds() / 60
    if x["status"] == "IN_PROGRESS" and minutes >= x["testDurationInMinutes"]:
        x["status"], x["endTime"] = "COMPLETED", now()
    return dict(x)


@instead("StartBgpFailoverTest")
def start_outage(call):
    p, x = call.params, find_interface(call)
    tests = SHELVES[SERVICE, call.region, "outage"]
    if any(outage(t)["status"] == "IN_PROGRESS" for t in tests.values() if t["virtualInterfaceId"] == x["id"]):
        no(f"There is already a test for {x['id']}.")  # words not checked
    t = {
        "testId": uid(),
        "virtualInterfaceId": x["id"],
        "bgpPeers": p.get("bgpPeers") or [y["id"] for y in peers_of(x)],
        "status": "IN_PROGRESS",  # word not checked
        "ownerAccount": x["data"]["ownerAccount"],
        "testDurationInMinutes": p.get("testDurationInMinutes") or 180,
        "startTime": now(),
    }
    tests[t["testId"]] = t
    return {"virtualInterfaceTest": dict(t)}


@instead("StopBgpFailoverTest")
def stop_outage(call):
    x = find_interface(call)
    for t in SHELVES[SERVICE, call.region, "outage"].values():
        if t["virtualInterfaceId"] == x["id"] and outage(t)["status"] == "IN_PROGRESS":
            t["status"], t["endTime"] = "STOPPED", now()  # word not checked
            return {"virtualInterfaceTest": dict(t)}
    no(f"There is no test for {x['id']}.")  # words not checked


@instead("ListVirtualInterfaceTestHistory")
def outages(call):
    p = call.params
    found = [
        t
        for t in map(outage, SHELVES[SERVICE, call.region, "outage"].values())
        if all(p.get(k) in (None, "", t[k]) for k in ("testId", "virtualInterfaceId", "status"))
    ]
    return listed(call, "virtualInterfaceTestHistory", found)
