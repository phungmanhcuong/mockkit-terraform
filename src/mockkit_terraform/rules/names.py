"""Route 53: zones, records, health checks, DNSSEC, traffic policies, lists of addresses.

Compared with recordings of real AWS, except where a line says "from the documentation".
Of the refusals only that of a forbidden address is in a recording. The words of all others come from the documentation of
AWS, its known messages, or moto, and are not checked, and "words not checked" marks those that were written here.
"""

import base64
import hashlib
import ipaddress
import json
import random
import re
import secrets
import string
from urllib.parse import parse_qsl

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
from moto.backends import get_backend
from moto.core.parse import PROTOCOL_PARSERS
from moto.core.responses import get_service_model
from werkzeug.datastructures import MultiDict

from ..layer import ACCOUNT, Refuse, backend, instead, now
from ..shelves import SHELVES, by_key, deepcopy, pick, since, tagged, uid, untagged

DNS = "route53"
ARRIVES = 1  # seconds until a change is on all name servers. On AWS about 30
OWN_TYPES = ("NS", "SOA")


def asked(call):
    """The request, also what is in its XML body."""
    op = get_service_model(DNS).operation_model(call.operation)
    query = MultiDict(parse_qsl(call.path.partition("?")[2], keep_blank_values=True))
    request = {"body": call.body, "headers": {}, "method": call.method}
    return PROTOCOL_PARSERS["rest-xml"](op).parse({**request, "url_params": call.uri, "url_path": "", "values": query})


def things(kind):
    """Route 53 has no regions: one shelf for all."""
    return SHELVES[DNS, "us-east-1", kind]


def code(n, first=""):
    return first + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(n))


def bare(x):
    """Z123 from /hostedzone/Z123"""
    return (x or "").split("/")[-1]


def place(path):
    return f"https://route53.amazonaws.com/2013-04-01/{path}"


def part(p, items, name, marker="Marker", key=lambda x: x["Id"]):
    """One page of a list, in the way of the older half of this service."""
    size, start = int(p.get("MaxItems") or 100), p.get(marker)
    keys = [bare(key(x)) for x in items]
    at = keys.index(bare(start)) if start and bare(start) in keys else 0
    out = {name: items[at : at + size], "IsTruncated": len(items) > at + size, "MaxItems": str(size)}
    if start:
        out["Marker"] = start
    return {**out, "NextMarker": keys[at + size]} if out["IsTruncated"] else out


def tokens(p, items, name):
    """One page of a list, in the way of its newer half."""
    at, size = int(p.get("NextToken") or 0), int(p.get("MaxResults") or 100)
    more = {"NextToken": str(at + size)} if len(items) > at + size else {}
    return {name: items[at : at + size], **more}


def change(comment=None):
    """All changes are first PENDING, and a moment later INSYNC."""
    x = {"Id": "/change/" + code(19, "C0"), "at": now(), "comment": comment}
    things("change")[bare(x["Id"])] = x
    return shown_change(x)


def shown_change(x):
    out = {"Id": x["Id"], "Status": "INSYNC" if since(x["at"]) > ARRIVES else "PENDING", "SubmittedAt": x["at"]}
    return {**out, "Comment": x["comment"]} if x["comment"] else out


@instead(DNS, "GetChange")
def get_change(call):
    x = things("change").get(bare(asked(call)["Id"]))
    if x is None:
        raise Refuse("NoSuchChange", f"Could not find resource with ID: {bare(asked(call)['Id'])}")  # words not checked
    return {"ChangeInfo": shown_change(x)}


# --- names and records ------------------------------------------------------------------------------------------------


def full(name):
    """As Route 53 keeps a name: small letters, a point at the end, and other characters as numbers."""
    name = re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), name.lower())
    name = name if name.endswith(".") else name + "."
    return "".join(
        c if c.isascii() and (c.isalnum() or c in "-_.") else "".join(rf"\{b:03o}" for b in c.encode()) for c in name
    )


def order(name):
    return name.rstrip(".").split(".")[::-1]


def record_order(r):
    return order(r["Name"]), r["Type"], r.get("SetIdentifier") or ""


def inside(name, zone):
    return name == zone["name"] or name.endswith("." + zone["name"])


def said(r):
    more = f", set-identifier='{r['SetIdentifier']}'" if r.get("SetIdentifier") else ""
    return f"[name='{r['Name']}', type='{r['Type']}'{more}]"


ROUTING = (
    "Weight",
    "Region",
    "Failover",
    "GeoLocation",
    "MultiValueAnswer",
    "CidrRoutingConfig",
    "GeoProximityLocation",
)


def well_formed(action, r):
    """What a record must have, before anybody looks at the zone."""
    where = f"Change with [Action={action}, Name={r['Name']}, Type={r['Type']}, SetIdentifier={r.get('SetIdentifier') or 'null'}]"
    plain = "TTL" in r and r.get("ResourceRecords")
    found = [k for k, v in (("AliasTarget", r.get("AliasTarget")), ("all", plain)) if v]
    if len(found) != 1 and not r.get("TrafficPolicyInstanceId"):
        what = "none" if not found else "more than one"
        raise Refuse(
            "InvalidInput",
            "Invalid request: Expected exactly one of [AliasTarget, all of [TTL, and ResourceRecords], or "
            f"TrafficPolicyInstanceId], but found {what} in {where}",
        )
    ways = [k for k in ROUTING if r.get(k) is not None]
    if r.get("SetIdentifier") and len(ways) != 1:
        raise Refuse(
            "InvalidInput",
            "Invalid request: Expected exactly one of [Weight, Region, Failover, GeoLocation, MultiValueAnswer, "
            f"CidrRoutingConfig, or GeoProximityLocation], but found {'none' if not ways else 'more than one'} in {where}",
        )
    if ways and not r.get("SetIdentifier"):
        raise Refuse("InvalidInput", f"Invalid request: Missing field 'SetIdentifier' in {where}")


def bad_value(r):
    for x in r.get("ResourceRecords") or []:
        v, problem = x["Value"], None
        if r["Type"] in ("A", "AAAA"):
            n = 4 if r["Type"] == "A" else 6
            try:
                (ipaddress.IPv4Address if n == 4 else ipaddress.IPv6Address)(v)
            except ValueError:
                word = "ARRDATAIllegalIPv4Address" if n == 4 else "AAAARRDATAIllegalIPv6Address"
                problem = f"{word} (Value is not a valid IPv{n} address)"
        elif r["Type"] in ("TXT", "SPF") and not re.fullmatch(r'\s*("([^"\\]|\\.)*"\s*)+', v, re.S):
            problem = "InvalidCharacterString (Value should be enclosed in quotation marks)"
        if problem:
            return f"Invalid Resource Record: 'FATAL problem: {problem} encountered with '{v}''"
    return None


def alias_problem(zone, records, r):
    """An alias to a zone of this account must lead to a record that is there."""
    a = r.get("AliasTarget")
    target = things("zone").get(bare(a["HostedZoneId"])) if a else None
    if target is None:
        return None
    text = f"Tried to create an alias that targets {a['DNSName']}, type {r['Type']} in zone {target['id']}, but "
    if not inside(a["DNSName"], target):
        return text + "the alias target name does not lie within the target zone"
    there = records if target is zone else target["records"]
    if not any(x["Name"] == a["DNSName"] and x["Type"] == r["Type"] for x in there):
        return text + "that target was not found"
    return None


def together(zone, records):
    """Records that cannot live beside each other."""
    names = {}
    for r in records:
        names.setdefault(r["Name"], {}).setdefault(r["Type"], []).append(r)
    for name, types in names.items():
        if "CNAME" in types and name == zone["name"]:
            yield name, f"RRSet of type CNAME with DNS name {name} is not permitted at apex in zone {zone['name']}"
        elif "CNAME" in types and len(types) > 1:
            text = f"RRSet of type CNAME with DNS name {name} is not permitted as it conflicts with other records"
            yield name, f"{text} with the same DNS name in zone {zone['name']}"
        for type_, sets in types.items():
            ways = {next((k for k in ROUTING if r.get(k) is not None), None) for r in sets}
            if len(ways) > 1:
                text = f"RRSet with DNS name {name}, type {type_} cannot be created as other RRSets exist"
                yield name, f"{text} with the same name and type."


def changed_records(zone, changes):
    """The records after all these changes. All of them are good, or nothing happens."""
    records, wrong, touched = list(zone["records"]), [], set()
    for c in changes:
        action, r = c["Action"], deepcopy(c["ResourceRecordSet"])
        well_formed(action, r)
        r["Name"] = full(r["Name"])
        if r.get("AliasTarget"):
            r["AliasTarget"]["DNSName"] = full(r["AliasTarget"]["DNSName"])
        if not inside(r["Name"], zone):
            wrong.append(f"RRSet with DNS name {r['Name']} is not permitted in zone {zone['name']}")
            continue
        old = next((x for x in records if record_order(x) == record_order(r)), None)
        if action == "CREATE" and old:
            wrong.append(f"Tried to create resource record set {said(r)} but it already exists")
        elif action == "DELETE":
            if old is None:
                wrong.append(f"Tried to delete resource record set {said(r)} but it was not found")
            elif old != r:
                text = "but the values provided do not match the current values"
                wrong.append(f"Tried to delete resource record set {said(r)} {text}")
            elif r["Name"] == zone["name"] and r["Type"] in OWN_TYPES:
                kind = (
                    "exactly one SOA record." if r["Type"] == "SOA" else "at least one NS record for the zone itself."
                )
                wrong.append(f"A HostedZone must contain {kind}")
            else:
                records.remove(old)
        else:
            if problem := bad_value(r):
                wrong.append(problem)
            check = r.get("HealthCheckId")
            if check and check not in things("check"):
                raise Refuse("NoSuchHealthCheck", f"A health check with id {check} does not exist.")
            if old:
                records.remove(old)
            values = {v["Value"] for v in r.get("ResourceRecords") or []}
            if r.get("MultiValueAnswer") and any(
                (o["Name"], o["Type"]) == (r["Name"], r["Type"])
                and o.get("MultiValueAnswer")
                and values & {v["Value"] for v in o.get("ResourceRecords") or []}
                for o in records
            ):
                wrong.append(
                    f"RRSet with DNS name {r['Name']}, type {r['Type']}, SetIdentifier {r['SetIdentifier']} cannot be "
                    "created because a multivalue answer rrset exists with the same name, type, and value."
                )
            records.append(r)
            touched.add(r["Name"])
    wrong += [text for r in records if r["Name"] in touched and (text := alias_problem(zone, records, r))]
    wrong += [text for name, text in together(zone, records) if name in touched]
    if wrong:
        raise Refuse("InvalidChangeBatch", f"[{', '.join(wrong)}]")
    return records


@instead(DNS, "ChangeResourceRecordSets")
def change_records(call):
    p = asked(call)
    zone, batch = find_zone(p["HostedZoneId"]), p["ChangeBatch"]
    if zone["service"]:
        text = f"The resource hostedzone/{zone['id']} can only be managed through AWS Cloud Map ({zone['service']})"
        raise Refuse("AccessDenied", text, 403)
    count = sum(
        len(c["ResourceRecordSet"].get("ResourceRecords") or []) * (1 + (c["Action"] == "UPSERT"))
        for c in batch["Changes"]
    )
    if count > 1000:
        raise Refuse("InvalidChangeBatch", "[Number of records limit of 1000 exceeded.]")
    zone["records"] = changed_records(zone, batch["Changes"])
    return {"ChangeInfo": change(batch.get("Comment"))}


@instead(DNS, "ListResourceRecordSets")
def list_records(call):
    p = asked(call)
    records = sorted(find_zone(p["HostedZoneId"])["records"], key=record_order)
    if p.get("StartRecordType") and not p.get("StartRecordName"):
        raise Refuse("InvalidInput", "The input is not valid")
    if p.get("StartRecordName"):
        first = order(full(p["StartRecordName"])), p.get("StartRecordType") or "", p.get("StartRecordIdentifier") or ""
        records = [r for r in records if record_order(r) >= first]
    size = min(int(p.get("MaxItems") or 100), 300)
    out = {"ResourceRecordSets": records[:size], "IsTruncated": len(records) > size, "MaxItems": str(size)}
    if out["IsTruncated"]:
        n = records[size]
        out.update(NextRecordName=n["Name"], NextRecordType=n["Type"])
        if n.get("SetIdentifier"):
            out["NextRecordIdentifier"] = n["SetIdentifier"]
    return out


@instead(DNS, "TestDNSAnswer")
def test_answer(call):  # from the documentation
    p = asked(call)
    zone, name = find_zone(p["HostedZoneId"]), full(p["RecordName"])
    data = [
        x["Value"]
        for r in zone["records"]
        if (r["Name"], r["Type"]) == (name, p["RecordType"])
        for x in r.get("ResourceRecords") or []
    ]
    there = any(r["Name"] == name for r in zone["records"])
    return {
        "Nameserver": zone["servers"][0],
        "RecordName": name.rstrip("."),
        "RecordType": p["RecordType"],
        "RecordData": data,
        "ResponseCode": "NOERROR" if there else "NXDOMAIN",
        "Protocol": "UDP",
    }


# --- zones ------------------------------------------------------------------------------------------------------------


def find_zone(id_):
    zone = things("zone").get(bare(id_))
    if zone is None:
        raise Refuse("NoSuchHostedZone", f"No hosted zone found with ID: {bare(id_)}")
    return zone


def four_servers():
    """One of each kind, in any order."""
    kinds = [(0, "com"), (1, "net"), (2, "org"), (3, "co.uk")]
    random.shuffle(kinds)
    return [f"ns-{n * 512 + random.randrange(512)}.awsdns-{random.randrange(64):02d}.{end}" for n, end in kinds]


INNER_SERVERS = ["ns-1536.awsdns-00.co.uk", "ns-0.awsdns-00.com", "ns-1024.awsdns-00.org", "ns-512.awsdns-00.net"]


def new_zone(name, reference, vpc=None, comment=None, delegation=None, service=None):
    """A zone starts with its name servers and the record of who is responsible."""
    servers = INNER_SERVERS if vpc else delegation["servers"] if delegation else four_servers()
    zone = {
        "id": code(19, "Z0"),
        "name": full(name),
        "reference": reference,
        "comment": comment,
        "private": bool(vpc),
        "vpcs": [vpc] if vpc else [],
        "allowed": [],
        "servers": servers,
        "delegation": delegation["id"] if delegation else None,
        "service": service,
        "keys": {},
        "signing": "NOT_SIGNING",
        "features": {},
        "checks": {},
        "tags": [],
    }
    who = f"{servers[0]}. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400"
    zone["records"] = [
        {"Name": zone["name"], "Type": "NS", "TTL": 172800, "ResourceRecords": [{"Value": s + "."} for s in servers]},
        {"Name": zone["name"], "Type": "SOA", "TTL": 900, "ResourceRecords": [{"Value": who}]},
    ]
    things("zone")[zone["id"]] = zone
    return zone


CHECKS = {  # what AWS looks at before it takes a change, and whether a new zone has it on
    "NS_OCCLUSION_CHECK": "DISABLED",
    "NS_DELEGATION_AUTHORITY_CHECK": "ENABLED",
    "NS_FORMAT_CHECK": "ENABLED",
    "ALIAS_TARGET_CHECK": "DISABLED",
    "ACTIVE_RECORD_CHECK": "DISABLED",
    "ACTIVE_DELEGATION_CHECK": "DISABLED",
}


def features(zone):
    own = {"PublicDNSFallbackStatus": "DISABLED"} if zone["private"] else {"AcceleratedRecoveryStatus": "DISABLED"}
    checks = {**CHECKS, **zone["checks"]}
    if zone["private"]:
        del checks["NS_DELEGATION_AUTHORITY_CHECK"]
    named = [{"Name": k, "Status": v} for k, v in checks.items()]
    return {**own, **zone["features"], "ChangeHistory": {"Status": "DISABLED"}, "ChangeGuardrails": named}


def shown_zone(zone):
    out = {
        "Id": "/hostedzone/" + zone["id"],
        "Name": zone["name"],
        "CallerReference": zone["reference"],
        "Config": {
            **pick({"Comment": zone["comment"]}, "Comment"),
            "PrivateZone": zone["private"],
            "HostedZoneTier": "STANDARD",
        },
        "ResourceRecordSetCount": len(zone["records"]),
        "Features": features(zone),
    }
    if zone["service"]:
        out["LinkedService"] = {"ServicePrincipal": "servicediscovery.amazonaws.com", "Description": zone["service"]}
    return out


def shown_servers(zone):
    given = things("delegation").get(zone["delegation"])
    return shown_delegation(given) if given else {"NameServers": zone["servers"]}


def known_vpc(vpc):
    try:
        backend("ec2", vpc["VPCRegion"]).get_vpc(vpc["VPCId"])
        return vpc["VPCId"] in backend("ec2", vpc["VPCRegion"]).vpcs
    except Exception:
        return False


def check_vpc(vpc, name, zone=None):
    """The network exists, and does not know another zone of this name."""
    if vpc not in (zone or {}).get("allowed", []) and not known_vpc(vpc):
        text = (
            f"The VPC {vpc['VPCId']} in region {vpc['VPCRegion']} that you provided is not valid."  # words not checked
        )
        raise Refuse("InvalidVPCId", text)
    for z in things("zone").values():
        if z["name"] == name and vpc in z["vpcs"]:
            raise Refuse(
                "ConflictingDomainExists",
                f"The VPC {vpc['VPCId']} in region {vpc['VPCRegion']} has already been associated with the hosted zone "
                f"{z['id']} with the same domain name.",
            )


@instead(DNS, "CreateHostedZone")
def create_zone(call):
    p = asked(call)
    name, vpc, config = full(p["Name"]), p.get("VPC"), p.get("HostedZoneConfig") or {}
    if any(z["reference"] == p["CallerReference"] for z in things("zone").values()):
        text = "A hosted zone has already been created with the specified caller reference."
        raise Refuse("HostedZoneAlreadyExists", text)
    if vpc:
        check_vpc(vpc, name)
    given = None
    if p.get("DelegationSetId"):
        given = find_delegation(p["DelegationSetId"])
        if vpc:
            raise Refuse("InvalidInput", "A private hosted zone cannot have a delegation set.")  # words not checked
        if any(z["delegation"] == given["id"] and z["name"] == name for z in things("zone").values()):
            raise Refuse(
                "ConflictingDomainExists",
                f"Cannot create hosted zone with DelegationSetId DelegationSetId:{given['id']} as the DNSName{name} "
                "conflicts with existing ones sharing the delegation set",
            )
    zone = new_zone(name, p["CallerReference"], vpc, config.get("Comment"), given)
    out = {"HostedZone": shown_zone(zone), "ChangeInfo": change(), "Location": place("hostedzone/" + zone["id"])}
    return {**out, "VPC": vpc} if vpc else {**out, "DelegationSet": shown_servers(zone)}


@instead(DNS, "GetHostedZone")
def get_zone(call):
    zone = find_zone(asked(call)["Id"])
    out = {"HostedZone": shown_zone(zone)}
    return {**out, "VPCs": zone["vpcs"]} if zone["private"] else {**out, "DelegationSet": shown_servers(zone)}


@instead(DNS, "ListHostedZones")
def list_zones(call):
    p, zones = asked(call), list(things("zone").values())
    if p.get("DelegationSetId"):
        given = find_delegation(p["DelegationSetId"])["id"]
        zones = [z for z in zones if z["delegation"] == given]
    if p.get("HostedZoneType") == "PrivateHostedZone":
        zones = [z for z in zones if z["private"]]
    return part(p, [shown_zone(z) for z in zones], "HostedZones")


@instead(DNS, "ListHostedZonesByName")
def list_zones_by_name(call):
    p = asked(call)
    zones = sorted(things("zone").values(), key=lambda z: (order(z["name"]), z["id"]))
    if p.get("DNSName"):
        first = order(full(p["DNSName"])), bare(p.get("HostedZoneId"))
        zones = [z for z in zones if (order(z["name"]), z["id"]) >= first]
    size = int(p.get("MaxItems") or 100)
    out = {
        "HostedZones": [shown_zone(z) for z in zones[:size]],
        "IsTruncated": len(zones) > size,
        "MaxItems": str(size),
    }
    if out["IsTruncated"]:
        out.update(NextDNSName=zones[size]["name"], NextHostedZoneId=zones[size]["id"])
    return {**out, **pick(p, "DNSName", "HostedZoneId")}


@instead(DNS, "ListHostedZonesByVPC")
def list_zones_by_vpc(call):
    p = asked(call)
    vpc, size = {"VPCRegion": p["VPCRegion"], "VPCId": p["VPCId"]}, int(p.get("MaxItems") or 100)
    if not known_vpc(vpc):
        raise Refuse(
            "InvalidInput", f"The VPC {p['VPCId']} in region {p['VPCRegion']} is not valid."
        )  # words not checked
    owner = lambda z: (
        {"OwningService": "servicediscovery.amazonaws.com"} if z["service"] else {"OwningAccount": ACCOUNT}
    )
    found = [
        {"HostedZoneId": z["id"], "Name": z["name"], "Owner": owner(z)}
        for z in things("zone").values()
        if vpc in z["vpcs"]
    ]
    return {**tokens({**p, "MaxResults": size}, found, "HostedZoneSummaries"), "MaxItems": str(size)}


@instead(DNS, "GetHostedZoneCount")
def count_zones(call):
    return {"HostedZoneCount": len(things("zone"))}


@instead(DNS, "UpdateHostedZoneComment")
def comment_zone(call):
    p = asked(call)
    zone = find_zone(p["Id"])
    zone["comment"] = p.get("Comment")
    return {"HostedZone": shown_zone(zone)}


@instead(DNS, "UpdateHostedZoneFeatures")
def zone_features(call):  # from the documentation
    p = asked(call)
    zone = find_zone(p["HostedZoneId"])
    if zone["private"] and p.get("EnableAcceleratedRecovery"):
        text = "Accelerated recovery is only for public hosted zones."  # words not checked
        raise Refuse("InvalidInput", text)
    if not p.get("DryRun"):
        words = {
            "EnableAcceleratedRecovery": "AcceleratedRecoveryStatus",
            "EnablePublicDNSFallback": "PublicDNSFallbackStatus",
        }
        for asked_for, shown in words.items():
            if p.get(asked_for) is not None:
                zone["features"][shown] = "ENABLED" if p[asked_for] else "DISABLED"
        zone["checks"].update({c["Name"]: c["Status"] for c in p.get("ChangeGuardrails") or []})
    return {}


def not_own(zone):
    return [r for r in zone["records"] if r["Name"] != zone["name"] or r["Type"] not in OWN_TYPES]


def remove_zone(zone):
    del things("zone")[zone["id"]]
    for k in [k for k, x in things("log").items() if x["HostedZoneId"] == zone["id"]]:
        del things("log")[k]


@instead(DNS, "DeleteHostedZone")
def delete_zone(call):
    zone = find_zone(asked(call)["Id"])
    if zone["service"]:
        text = f"The resource hostedzone/{zone['id']} can only be managed through AWS Cloud Map ({zone['service']})"
        raise Refuse("AccessDenied", text, 403)
    if not_own(zone):
        raise Refuse(
            "HostedZoneNotEmpty",
            "The specified hosted zone contains non-required resource record sets and so cannot be deleted.",
        )
    if zone["keys"]:
        raise Refuse(
            "HostedZoneNotEmpty",
            "The specified hosted zone contains DNSSEC Key Signing Keys and so cannot be deleted.",
        )
    remove_zone(zone)
    return {"ChangeInfo": change()}


@instead(DNS, "AssociateVPCWithHostedZone")
def associate(call):
    p = asked(call)
    zone, vpc = find_zone(p["HostedZoneId"]), p["VPC"]
    if not zone["private"]:
        text = "You're trying to associate a VPC with a public hosted zone. Amazon Route 53 doesn't support associating a VPC"
        raise Refuse("PublicZoneVPCAssociation", text + " with a public hosted zone.")
    check_vpc(vpc, zone["name"], zone)
    zone["vpcs"].append(vpc)
    return {"ChangeInfo": change(p.get("Comment"))}


@instead(DNS, "DisassociateVPCFromHostedZone")
def disassociate(call):
    p = asked(call)
    zone, vpc = find_zone(p["HostedZoneId"]), p["VPC"]
    if vpc not in zone["vpcs"]:
        text = f"The VPC: {vpc['VPCId']} is not associated with the hosted zone {zone['id']}."  # words not checked
        raise Refuse("VPCAssociationNotFound", text)
    if len(zone["vpcs"]) == 1:
        text = "The VPC that you're trying to disassociate from the private hosted zone is the last VPC that is associated with"
        text += " the hosted zone. Amazon Route 53 doesn't support disassociating the last VPC from a hosted zone."
        raise Refuse("LastVPCAssociation", text)
    zone["vpcs"].remove(vpc)
    return {"ChangeInfo": change(p.get("Comment"))}


# from the documentation: a network of another account may be connected after a permission


@instead(DNS, "CreateVPCAssociationAuthorization")
def allow_vpc(call):
    p = asked(call)
    zone = find_zone(p["HostedZoneId"])
    if not zone["private"]:
        raise Refuse("InvalidInput", f"The hosted zone {zone['id']} is not private.")  # words not checked
    if p["VPC"] not in zone["allowed"]:
        zone["allowed"].append(p["VPC"])
    return {"HostedZoneId": zone["id"], "VPC": p["VPC"]}


@instead(DNS, "ListVPCAssociationAuthorizations")
def allowed_vpcs(call):
    p = asked(call)
    zone = find_zone(p["HostedZoneId"])
    return {"HostedZoneId": zone["id"], **tokens(p, zone["allowed"], "VPCs")}


@instead(DNS, "DeleteVPCAssociationAuthorization")
def disallow_vpc(call):
    p = asked(call)
    zone = find_zone(p["HostedZoneId"])
    if p["VPC"] not in zone["allowed"]:
        text = "The VPC that you specified is not authorized to be associated with the hosted zone."
        raise Refuse("VPCAssociationAuthorizationNotFound", text)
    zone["allowed"].remove(p["VPC"])
    return {}


LIMITS = {  # from the documentation: the usual numbers of an account
    "MAX_HEALTH_CHECKS_BY_OWNER": (200, lambda: len(things("check"))),
    "MAX_HOSTED_ZONES_BY_OWNER": (500, lambda: len(things("zone"))),
    "MAX_TRAFFIC_POLICY_INSTANCES_BY_OWNER": (5, lambda: len(things("instance"))),
    "MAX_REUSABLE_DELEGATION_SETS_BY_OWNER": (100, lambda: len(things("delegation"))),
    "MAX_TRAFFIC_POLICIES_BY_OWNER": (50, lambda: len(things("policy"))),
}


@instead(DNS, "GetAccountLimit")
def account_limit(call):
    type_ = asked(call)["Type"]
    if type_ not in LIMITS:
        raise Refuse("InvalidInput", f"The limit {type_} is not known.")  # words not checked
    value, count = LIMITS[type_]
    return {"Limit": {"Type": type_, "Value": value}, "Count": count()}


@instead(DNS, "GetHostedZoneLimit")
def zone_limit(call):
    p = asked(call)
    zone = find_zone(p["HostedZoneId"])
    if p["Type"] == "MAX_RRSETS_BY_ZONE":
        return {"Limit": {"Type": p["Type"], "Value": 10000}, "Count": len(zone["records"])}
    if not zone["private"]:
        raise Refuse("HostedZoneNotPrivate", f"The hosted zone {zone['id']} is not private.")  # words not checked
    return {"Limit": {"Type": p["Type"], "Value": 300}, "Count": len(zone["vpcs"])}


# --- sets of name servers. From the documentation ---------------------------------------------------------------------


def find_delegation(id_):
    x = things("delegation").get(bare(id_))
    if x is None:
        raise Refuse("NoSuchDelegationSet", f"No delegation set found with ID: {bare(id_)}")  # words not checked
    return x


def shown_delegation(x):
    return {"Id": "/delegationset/" + x["id"], "CallerReference": x["reference"], "NameServers": x["servers"]}


@instead(DNS, "CreateReusableDelegationSet")
def create_delegation(call):
    p = asked(call)
    if any(x["reference"] == p["CallerReference"] for x in things("delegation").values()):
        text = "A delegation set with the same owner and caller reference combination has already been created."
        raise Refuse("DelegationSetAlreadyCreated", text)
    zone = None
    if p.get("HostedZoneId"):
        zone = things("zone").get(bare(p["HostedZoneId"]))
        if zone is None:
            raise Refuse("HostedZoneNotFound", "The specified HostedZone can't be found.")
        if zone["delegation"]:
            raise Refuse(
                "DelegationSetAlreadyReusable", "The specified delegation set has already been marked as reusable."
            )
    x = {
        "id": code(19, "N0"),
        "reference": p["CallerReference"],
        "servers": zone["servers"] if zone else four_servers(),
    }
    things("delegation")[x["id"]] = x
    if zone:
        zone["delegation"] = x["id"]
    return {"DelegationSet": shown_delegation(x), "Location": place("delegationset/" + x["id"])}


@instead(DNS, "GetReusableDelegationSet")
def get_delegation(call):
    return {"DelegationSet": shown_delegation(find_delegation(asked(call)["Id"]))}


@instead(DNS, "ListReusableDelegationSets")
def list_delegations(call):
    out = part(asked(call), [shown_delegation(x) for x in things("delegation").values()], "DelegationSets")
    return {"Marker": "", **out}


@instead(DNS, "GetReusableDelegationSetLimit")
def delegation_limit(call):
    p = asked(call)
    x = find_delegation(p["DelegationSetId"])
    count = sum(z["delegation"] == x["id"] for z in things("zone").values())
    return {"Limit": {"Type": p["Type"], "Value": 100}, "Count": count}


@instead(DNS, "DeleteReusableDelegationSet")
def delete_delegation(call):
    x = find_delegation(asked(call)["Id"])
    if any(z["delegation"] == x["id"] for z in things("zone").values()):
        text = "The specified delegation contains associated hosted zones which must be deleted before the reusable delegation"
        raise Refuse("DelegationSetInUse", text + " set can be deleted.")
    del things("delegation")[x["id"]]
    return {}


# --- tags -------------------------------------------------------------------------------------------------------------


def with_tags(type_, id_):
    if type_ == "hostedzone":
        return find_zone(id_)
    return find_check(id_)


def tag_set(type_, id_):
    return {"ResourceType": type_, "ResourceId": id_, "Tags": by_key(with_tags(type_, id_)["tags"])}


@instead(DNS, "ChangeTagsForResource")
def change_tags(call):
    p = asked(call)
    x = with_tags(p["ResourceType"], p["ResourceId"])
    x["tags"] = tagged(untagged(x["tags"], p.get("RemoveTagKeys") or []), p.get("AddTags") or [])
    return {}


@instead(DNS, "ListTagsForResource")
def list_tags(call):
    p = asked(call)
    return {"ResourceTagSet": tag_set(p["ResourceType"], p["ResourceId"])}


@instead(DNS, "ListTagsForResources")
def list_many_tags(call):
    p = asked(call)
    return {"ResourceTagSets": [tag_set(p["ResourceType"], i) for i in p["ResourceIds"]]}


# --- health checks ----------------------------------------------------------------------------------------------------

WEB = ("HTTP", "HTTPS", "HTTP_STR_MATCH", "HTTPS_STR_MATCH")
RANGES = (  # from the documentation: from here AWS looks at the servers
    "15.177.0.0/18 54.183.255.128/26 54.228.16.0/26 54.232.40.64/26 54.241.32.64/26 54.243.31.192/26 54.244.52.192/26 "
    "54.245.168.0/26 54.248.220.0/26 54.250.253.192/26 54.251.31.128/26 54.252.79.128/26 54.252.254.192/26 "
    "54.255.254.192/26 107.23.255.0/26 176.34.159.192/26 177.71.207.128/26"
).split()


def find_check(id_):
    x = things("check").get(id_)
    if x is None:
        raise Refuse("NoSuchHealthCheck", f"A health check with id {id_} does not exist.")
    return x


def full_config(c):
    """What was asked, with what AWS adds itself."""
    c = {k: sorted(v) if isinstance(v, list) else v for k, v in c.items() if v not in (None, [], "")}
    kind = c["Type"]
    c = {"Inverted": False, "Disabled": False, **c}
    if kind in (*WEB, "TCP"):
        c = {
            "RequestInterval": 30,
            "FailureThreshold": 3,
            "MeasureLatency": False,
            "EnableSNI": kind.startswith("HTTPS"),
            **c,
        }
        if kind in WEB:
            c.setdefault("Port", 443 if kind.startswith("HTTPS") else 80)
    return c


def check_config(c):
    kind = c["Type"]
    wrong = None
    if c.get("IPAddress"):
        ip = ipaddress.ip_address(c["IPAddress"])
        own = {a.public_ip for r in list(get_backend("ec2")[ACCOUNT].values()) for a in r.addresses}
        if str(ip) in own:  # the mock gives out addresses that lead nowhere, 127.x.x.x
            pass
        elif not ip.is_global or ip.is_multicast:  # private, local, or only for examples
            raise Refuse("InvalidInput", f"IPv{ip.version} address {ip} is forbidden")
    if kind in (*WEB, "TCP") and not (c.get("IPAddress") or c.get("FullyQualifiedDomainName")):
        wrong = "Invalid parameter : Exactly one of [IPAddress, FullyQualifiedDomainName] must be given."
    elif kind == "TCP" and not c.get("Port"):
        wrong = "Invalid parameter : Port must be specified for a health check of type TCP."
    elif kind.endswith("STR_MATCH") and not c.get("SearchString"):
        wrong = "Invalid parameter : SearchString must be specified."
    elif kind == "CALCULATED":
        lost = [i for i in c.get("ChildHealthChecks") or [] if i not in things("check")]
        wrong = f"Invalid parameter : The health check {lost[0]} does not exist." if lost else None
    elif kind == "CLOUDWATCH_METRIC":
        a = c.get("AlarmIdentifier")
        if not a:
            wrong = "Invalid parameter : AlarmIdentifier must be specified."
        elif alarm(a) is None:
            wrong = f"Invalid parameter : The alarm {a['Name']} does not exist in region {a['Region']}."
    if wrong:
        raise Refuse("InvalidInput", wrong)  # words not checked


def alarm(a):
    return backend("cloudwatch", a["Region"]).alarms.get(a["Name"])


def shown_check(x):
    out = {
        "Id": x["id"],
        "CallerReference": x["reference"],
        "HealthCheckConfig": x["config"],
        "HealthCheckVersion": x["version"],
    }
    if x["config"].get("AlarmIdentifier") and (a := alarm(x["config"]["AlarmIdentifier"])):  # from the documentation
        about = {
            "EvaluationPeriods": a.evaluation_periods,
            "Threshold": a.threshold,
            "ComparisonOperator": a.comparison_operator,
            "Period": a.period,
            "MetricName": a.metric_name,
            "Namespace": a.namespace,
            "Statistic": a.statistic,
        }
        out["CloudWatchAlarmConfiguration"] = {k: v for k, v in about.items() if v is not None}
        out["CloudWatchAlarmConfiguration"]["Dimensions"] = [
            {"Name": d.name, "Value": d.value} for d in a.dimensions or []
        ]
    return out


@instead(DNS, "CreateHealthCheck")
def create_check(call):
    p = asked(call)
    check_config(p["HealthCheckConfig"])
    config = full_config(p["HealthCheckConfig"])
    x = next((x for x in things("check").values() if x["reference"] == p["CallerReference"]), None)
    if x and x["config"] != config:
        text = "A health check with the same caller reference already exists, with other settings."  # words not checked
        raise Refuse("HealthCheckAlreadyExists", text)
    x = x or {"id": uid(), "reference": p["CallerReference"], "config": config, "version": 1, "tags": []}
    things("check")[x["id"]] = x
    return {"HealthCheck": shown_check(x), "Location": place("healthcheck/" + x["id"])}


@instead(DNS, "GetHealthCheck")
def get_check(call):
    return {"HealthCheck": shown_check(find_check(asked(call)["HealthCheckId"]))}


@instead(DNS, "ListHealthChecks")
def list_checks(call):
    return part(asked(call), [shown_check(x) for x in things("check").values()], "HealthChecks")


@instead(DNS, "GetHealthCheckCount")
def count_checks(call):
    return {"HealthCheckCount": len(things("check"))}


@instead(DNS, "UpdateHealthCheck")
def update_check(call):
    p = asked(call)
    x = find_check(p["HealthCheckId"])
    if p.get("HealthCheckVersion") not in (None, x["version"]):
        text = "The value of HealthCheckVersion in the request doesn't match the value in the health check."
        raise Refuse("HealthCheckVersionMismatch", text)
    config = {k: v for k, v in x["config"].items() if k not in (p.get("ResetElements") or [])}
    config.update({k: v for k, v in p.items() if k not in ("HealthCheckId", "HealthCheckVersion", "ResetElements")})
    check_config(config)
    x["config"], x["version"] = full_config(config), x["version"] + 1
    return {"HealthCheck": shown_check(x)}


@instead(DNS, "DeleteHealthCheck")
def delete_check(call):
    del things("check")[find_check(asked(call)["HealthCheckId"])["id"]]
    return {}


# from the documentation: every check is well


@instead(DNS, "GetHealthCheckStatus")
def check_status(call):
    x = find_check(asked(call)["HealthCheckId"])
    return {"HealthCheckObservations": observations(x, "Success: HTTP Status Code 200, OK")}


@instead(DNS, "GetHealthCheckLastFailureReason")
def check_failure(call):
    find_check(asked(call)["HealthCheckId"])
    return {"HealthCheckObservations": []}


def observations(x, text):
    if x["config"]["Type"] not in (*WEB, "TCP"):
        raise Refuse("InvalidInput", "There is no status for a health check of this type.")  # words not checked
    places = [
        "us-east-1",
        "us-west-1",
        "us-west-2",
        "eu-west-1",
        "ap-southeast-1",
        "ap-southeast-2",
        "ap-northeast-1",
        "sa-east-1",
    ]
    return [
        {"Region": r, "IPAddress": a.split("/")[0], "StatusReport": {"Status": text, "CheckedTime": now()}}
        for r, a in zip(x["config"].get("Regions") or places, RANGES, strict=False)
    ]


@instead(DNS, "GetCheckerIpRanges")
def checker_ranges(call):
    return {"CheckerIpRanges": RANGES}


# --- the log of all questions -----------------------------------------------------------------------------------------


@instead(DNS, "CreateQueryLoggingConfig")
def create_log(call):  # from the documentation
    p = asked(call)
    zone, target = find_zone(p["HostedZoneId"]), p["CloudWatchLogsLogGroupArn"]
    found = re.fullmatch(r"arn:aws:logs:us-east-1:(\d{12}):log-group:([^:]+)(:\*)?", target)
    if not found or zone["private"]:
        raise Refuse("InvalidInput", "The ARN for the CloudWatch Logs log group is invalid")
    logs = backend("logs", "us-east-1")
    if found[2] not in logs.groups:
        raise Refuse("NoSuchCloudWatchLogsLogGroup", "The specified CloudWatch Logs log group doesn't exist.")
    if any(x["HostedZoneId"] == zone["id"] for x in things("log").values()):
        text = "A query logging configuration already exists for this hosted zone"
        raise Refuse("QueryLoggingConfigAlreadyExists", text)
    if not any("route53.amazonaws.com" in str(x.policy_document) for x in logs.resource_policies.values()):
        text = "The resource policy that you're using for Route 53 query logging doesn't grant Route 53 sufficient permission"
        raise Refuse(
            "InsufficientCloudWatchLogsResourcePolicy", text + " to create a log stream for the specified log group."
        )
    x = {"Id": uid(), "HostedZoneId": zone["id"], "CloudWatchLogsLogGroupArn": target}
    things("log")[x["Id"]] = x
    return {"QueryLoggingConfig": x, "Location": place("queryloggingconfig/" + x["Id"])}


def find_log(call):
    x = things("log").get(asked(call)["Id"])
    if x is None:
        raise Refuse("NoSuchQueryLoggingConfig", "The query logging configuration does not exist")
    return x


@instead(DNS, "GetQueryLoggingConfig")
def get_log(call):
    return {"QueryLoggingConfig": find_log(call)}


@instead(DNS, "ListQueryLoggingConfigs")
def list_logs(call):
    p = asked(call)
    zone = find_zone(p["HostedZoneId"])["id"] if p.get("HostedZoneId") else None
    return tokens(p, [x for x in things("log").values() if zone in (None, x["HostedZoneId"])], "QueryLoggingConfigs")


@instead(DNS, "DeleteQueryLoggingConfig")
def delete_log(call):
    del things("log")[find_log(call)["Id"]]
    return {}


# --- signed zones. From the documentation -----------------------------------------------------------------------------


def wire_name(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.rstrip(".").split(".")) + b"\0"


def signing_key(kms_arn):
    """The public half of a key that can sign a zone."""
    found = re.fullmatch(r"arn:aws:kms:us-east-1:\d{12}:key/(.+)", kms_arn)
    key = backend("kms").keys.get(found[1]) if found else None
    if key is None or key.key_spec != "ECC_NIST_P256" or key.key_usage != "SIGN_VERIFY" or not key.enabled:
        text = "The KeyManagementServiceArn that you specified isn't valid to use with DNSSEC signing."
        raise Refuse("InvalidKMSArn", text)
    if "dnssec-route53.amazonaws.com" not in str(key.policy):
        text = "The key policy does not let dnssec-route53.amazonaws.com use the customer managed key."  # words not checked
        raise Refuse("InvalidKMSArn", text)
    public = load_der_public_key(key.private_key.public_key())
    return public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)[1:]


def shown_key(zone, k):
    data = (257).to_bytes(2, "big") + bytes([3, 13]) + k["public"]
    total = sum(b << 8 if i % 2 == 0 else b for i, b in enumerate(data))
    tag = (total + (total >> 16)) & 0xFFFF
    digest = hashlib.sha256(wire_name(zone["name"]) + data).hexdigest().upper()
    public = base64.b64encode(k["public"]).decode()
    return {
        "Name": k["name"],
        "KmsArn": k["kms"],
        "Flag": 257,
        "SigningAlgorithmMnemonic": "ECDSAP256SHA256",
        "SigningAlgorithmType": 13,
        "DigestAlgorithmMnemonic": "SHA-256",
        "DigestAlgorithmType": 2,
        "KeyTag": tag,
        "DigestValue": digest,
        "PublicKey": public,
        "DSRecord": f"{tag} 13 2 {digest}",
        "DNSKEYRecord": f"257 3 13 {public}",
        "Status": k["status"],
        "CreatedDate": k["created"],
        "LastModifiedDate": k["changed"],
    }


def find_key(p):
    zone = things("zone").get(bare(p["HostedZoneId"]))
    k = zone["keys"].get(p["Name"]) if zone else None
    if k is None:
        raise Refuse("NoSuchKeySigningKey", "The specified key-signing key (KSK) doesn't exist.")
    return zone, k


@instead(DNS, "CreateKeySigningKey")
def create_key(call):
    p = asked(call)
    zone = find_zone(p["HostedZoneId"])
    if zone["private"]:
        text = "DNSSEC signing is only for public hosted zones."  # words not checked
        raise Refuse("InvalidInput", text)
    if not re.fullmatch(r"[A-Za-z0-9_]{3,128}", p["Name"]):
        raise Refuse(
            "InvalidKeySigningKeyName", "The key-signing key (KSK) name that you specified isn't a valid name."
        )
    if p["Status"] not in ("ACTIVE", "INACTIVE"):
        text = "The key-signing key (KSK) status isn't valid or another KSK has the status INTERNAL_FAILURE."
        raise Refuse("InvalidKeySigningKeyStatus", text)
    if p["Name"] in zone["keys"]:
        text = (
            "You've already created a key-signing key (KSK) with this name or with the same customer managed key ARN."
        )
        raise Refuse("KeySigningKeyAlreadyExists", text)
    if len(zone["keys"]) == 2:
        raise Refuse("TooManyKeySigningKeys", "You've reached the limit for the number of key-signing keys (KSKs).")
    arn_ = p["KeyManagementServiceArn"]
    k = {"name": p["Name"], "kms": arn_, "status": p["Status"], "public": signing_key(arn_), "created": now()}
    zone["keys"][p["Name"]] = {**k, "changed": k["created"]}
    path = f"keysigningkey/{zone['id']}/{p['Name']}"
    return {"ChangeInfo": change(), "KeySigningKey": shown_key(zone, zone["keys"][p["Name"]]), "Location": place(path)}


@instead(DNS, "ActivateKeySigningKey")
def activate_key(call):
    _, k = find_key(asked(call))
    k.update(status="ACTIVE", changed=now())
    return {"ChangeInfo": change()}


@instead(DNS, "DeactivateKeySigningKey")
def deactivate_key(call):
    zone, k = find_key(asked(call))
    others = [x for x in zone["keys"].values() if x is not k and x["status"] == "ACTIVE"]
    if zone["signing"] == "SIGNING" and k["status"] == "ACTIVE" and not others:
        text = "The key-signing key (KSK) that you specified can't be deactivated because it's the only KSK for a "
        text += "currently-enabled DNSSEC. Disable DNSSEC signing, or add or enable another KSK."
        raise Refuse("KeySigningKeyInUse", text)
    k.update(status="INACTIVE", changed=now())
    return {"ChangeInfo": change()}


@instead(DNS, "DeleteKeySigningKey")
def delete_key(call):
    zone, k = find_key(asked(call))
    if k["status"] == "ACTIVE":
        text = "The key-signing key (KSK) status isn't valid or another KSK has the status INTERNAL_FAILURE."
        raise Refuse("InvalidKeySigningKeyStatus", text)
    del zone["keys"][k["name"]]
    return {"ChangeInfo": change()}


@instead(DNS, "GetDNSSEC")
def get_dnssec(call):
    zone = find_zone(asked(call)["HostedZoneId"])
    if zone["private"]:
        raise Refuse("InvalidArgument", "Private hosted zones cannot be DNSSEC signed.")  # words not checked
    keys = [shown_key(zone, k) for k in zone["keys"].values()]
    return {"Status": {"ServeSignature": zone["signing"]}, "KeySigningKeys": keys}


@instead(DNS, "EnableHostedZoneDNSSEC")
def enable_dnssec(call):
    zone = find_zone(asked(call)["HostedZoneId"])
    if not any(k["status"] == "ACTIVE" for k in zone["keys"].values()):
        text = "There isn't a key-signing key (KSK) with ACTIVE status."  # words not checked
        raise Refuse("KeySigningKeyWithActiveStatusNotFound", text)
    zone["signing"] = "SIGNING"
    return {"ChangeInfo": change()}


@instead(DNS, "DisableHostedZoneDNSSEC")
def disable_dnssec(call):
    zone = find_zone(asked(call)["HostedZoneId"])
    if not zone["keys"]:
        raise Refuse("DNSSECNotFound", "The hosted zone doesn't have any DNSSEC resources.")
    zone["signing"] = "NOT_SIGNING"
    return {"ChangeInfo": change()}


# --- lists of addresses. From the documentation -----------------------------------------------------------------------


def find_collection(id_):
    x = things("collection").get(id_)
    if x is None:
        text = "The CIDR collection you specified, doesn't exist."
        raise Refuse("NoSuchCidrCollectionException", text)
    return x


def shown_collection(x):
    return {"Arn": "arn:aws:route53:::cidrcollection/" + x["id"], "Id": x["id"], **pick(x, "Name", "Version")}


def cidr_users(collection, location=None):
    for zone in things("zone").values():
        for r in zone["records"]:
            c = r.get("CidrRoutingConfig") or {}
            if c.get("CollectionId") == collection and location in (None, c.get("LocationName")):
                yield r


@instead(DNS, "CreateCidrCollection")
def create_collection(call):
    p = asked(call)
    if any(x["Name"] == p["Name"] for x in things("collection").values()):
        text = "A CIDR collection with this name and a different caller reference already exists in this account."
        raise Refuse("CidrCollectionAlreadyExistsException", text)
    x = {"id": uid(), "Name": p["Name"], "Version": 1, "places": {}}
    things("collection")[x["id"]] = x
    return {"Collection": shown_collection(x), "Location": place("cidrcollection/" + x["id"])}


@instead(DNS, "ChangeCidrCollection")
def change_collection(call):
    p = asked(call)
    x = find_collection(p["Id"])
    if p.get("CollectionVersion") not in (None, x["Version"]):
        text = "The CIDR collection version you provided, doesn't match the one in the CIDR collections table."
        raise Refuse("CidrCollectionVersionMismatchException", text)
    places = deepcopy(x["places"])
    for c in p["Changes"]:
        name, blocks = c["LocationName"], [str(ipaddress.ip_network(b, strict=False)) for b in c["CidrList"]]
        there = places.setdefault(name, [])
        if c["Action"] == "PUT":
            there += [b for b in blocks if b not in there]
        else:
            places[name] = [b for b in there if b not in blocks]
        if not places[name]:
            del places[name]
            if any(cidr_users(x["id"], name)):
                text = "This CIDR block is already in use."  # words not checked
                raise Refuse("CidrBlockInUseException", text)
    x["places"], x["Version"] = places, x["Version"] + 1
    return {"Id": bare(change()["Id"])}


@instead(DNS, "ListCidrCollections")
def list_collections(call):
    return tokens(asked(call), [shown_collection(x) for x in things("collection").values()], "CidrCollections")


@instead(DNS, "ListCidrLocations")
def list_locations(call):
    p = asked(call)
    return tokens(
        p, [{"LocationName": n} for n in sorted(find_collection(p["CollectionId"])["places"])], "CidrLocations"
    )


@instead(DNS, "ListCidrBlocks")
def list_blocks(call):
    p = asked(call)
    places, name = find_collection(p["CollectionId"])["places"], p.get("LocationName")
    if name and name not in places:
        raise Refuse(
            "NoSuchCidrLocationException", "The CIDR collection location doesn't match any locations in your account."
        )
    found = [{"CidrBlock": b, "LocationName": n} for n in sorted(places) if name in (None, n) for b in places[n]]
    return tokens(p, found, "CidrBlocks")


@instead(DNS, "DeleteCidrCollection")
def delete_collection(call):
    x = find_collection(asked(call)["Id"])
    if x["places"] or any(cidr_users(x["id"])):
        text = "This CIDR collection is in use, and isn't empty."
        raise Refuse("CidrCollectionInUseException", text)
    del things("collection")[x["id"]]
    return {}


# --- traffic policies. From the documentation -------------------------------------------------------------------------


def document(text):
    """The kind of records that a policy makes."""
    try:
        d = json.loads(text)
        points = {e["Type"] for e in d.get("Endpoints", {}).values()}
        rules = d.get("Rules", {})
        good = d["AWSPolicyFormatVersion"] and d["RecordType"] and points <= {"value", "cloudfront", "elastic-load-balancer",
            "application-load-balancer", "network-load-balancer", "elastic-beanstalk", "s3-website"}  # fmt: skip
        good = good and (d.get("StartEndpoint") in d.get("Endpoints", {}) or d.get("StartRule") in rules)
    except (ValueError, KeyError, TypeError, AttributeError):
        good = False
    if not good:
        text = "The format of the traffic policy document that you specified in the Document element is not valid."
        raise Refuse("InvalidTrafficPolicyDocument", text)
    return d["RecordType"]


def find_policy(p, id_="Id", version="Version"):
    versions = things("policy").get(p[id_])
    x = versions and next((x for x in versions if version is None or x["Version"] == int(p[version])), None)
    if not x:
        raise Refuse("NoSuchTrafficPolicy", "No traffic policy exists with the specified ID.")
    return x


@instead(DNS, "CreateTrafficPolicy")
def create_policy(call):
    p = asked(call)
    type_ = document(p["Document"])
    if any(v[0]["Name"] == p["Name"] for v in things("policy").values()):
        raise Refuse("TrafficPolicyAlreadyExists", "A traffic policy that has the same value for Name already exists.")
    x = {"Id": uid(), "Version": 1, "Name": p["Name"], "Type": type_, **pick(p, "Document", "Comment")}
    things("policy")[x["Id"]] = [x]
    return {"TrafficPolicy": x, "Location": place(f"trafficpolicy/{x['Id']}/1")}


@instead(DNS, "CreateTrafficPolicyVersion")
def create_policy_version(call):
    p = asked(call)
    find_policy(p, version=None)
    versions = things("policy")[p["Id"]]
    x = {**pick(versions[-1], "Id", "Name"), "Type": document(p["Document"]), **pick(p, "Document", "Comment")}
    x["Version"] = versions[-1]["Version"] + 1
    versions.append(x)
    return {"TrafficPolicy": x, "Location": place(f"trafficpolicy/{x['Id']}/{x['Version']}")}


@instead(DNS, "GetTrafficPolicy")
def get_policy(call):
    return {"TrafficPolicy": find_policy(asked(call))}


@instead(DNS, "UpdateTrafficPolicyComment")
def comment_policy(call):
    p = asked(call)
    x = find_policy(p)
    x["Comment"] = p["Comment"]
    return {"TrafficPolicy": x}


@instead(DNS, "ListTrafficPolicies")
def list_policies(call):
    found = [
        {**pick(v[-1], "Id", "Name", "Type"), "LatestVersion": v[-1]["Version"], "TrafficPolicyCount": len(v)}
        for v in things("policy").values()
    ]
    out = part(asked(call), found, "TrafficPolicySummaries", "TrafficPolicyIdMarker")
    return {**out, "TrafficPolicyIdMarker": out.pop("NextMarker", "")}  # Terraform reads on until it is empty


@instead(DNS, "ListTrafficPolicyVersions")
def list_policy_versions(call):
    p = asked(call)
    find_policy(p, version=None)
    versions, by_number = things("policy")[p["Id"]], lambda x: str(x["Version"])
    out = part(p, versions, "TrafficPolicies", "TrafficPolicyVersionMarker", by_number)
    return {**out, "TrafficPolicyVersionMarker": out.pop("NextMarker", "")}


@instead(DNS, "DeleteTrafficPolicy")
def delete_policy(call):
    x = find_policy(asked(call))
    if any(
        (i["TrafficPolicyId"], i["TrafficPolicyVersion"]) == (x["Id"], x["Version"])
        for i in things("instance").values()
    ):
        text = "One or more traffic policy instances were created by using the specified traffic policy."
        raise Refuse("TrafficPolicyInUse", text)
    things("policy")[x["Id"]].remove(x)
    if not things("policy")[x["Id"]]:
        del things("policy")[x["Id"]]
    return {}


def write_instance(i, policy):
    """The records of a policy in its zone."""
    zone = things("zone")[i["HostedZoneId"]]
    zone["records"] = [r for r in zone["records"] if r.get("TrafficPolicyInstanceId") != i["Id"]]
    points = json.loads(policy["Document"]).get("Endpoints", {}).values()
    values = [{"Value": e["Value"]} for e in points if e["Type"] == "value"]
    record = {"Name": i["Name"], "Type": policy["Type"], "TTL": i["TTL"], "ResourceRecords": values}
    if not values:
        first = next(iter(points))
        record = {
            **pick(record, "Name", "Type"),
            "AliasTarget": {"HostedZoneId": zone["id"], "EvaluateTargetHealth": False},
        }
        record["AliasTarget"]["DNSName"] = full(first.get("Value") or i["Name"])
    zone["records"].append({**record, "TrafficPolicyInstanceId": i["Id"]})


def shown_instance(i):
    out = {k: v for k, v in i.items() if k not in ("at", "word")}
    return {**out, "State": "Applied" if since(i["at"]) > ARRIVES else i["word"], "Message": ""}


def find_instance(id_):
    i = things("instance").get(id_)
    if i is None:
        raise Refuse("NoSuchTrafficPolicyInstance", "No traffic policy instance exists with the specified ID.")
    return i


@instead(DNS, "CreateTrafficPolicyInstance")
def create_instance(call):
    p = asked(call)
    zone, name = find_zone(p["HostedZoneId"]), full(p["Name"])
    policy = find_policy(p, "TrafficPolicyId", "TrafficPolicyVersion")
    if not inside(name, zone):
        raise Refuse("InvalidInput", f"RRSet with DNS name {name} is not permitted in zone {zone['name']}")
    if any((r["Name"], r["Type"]) == (name, policy["Type"]) for r in zone["records"]):
        text = f"The hosted zone has already records with the name {name} and the type {policy['Type']}."  # words not checked
        raise Refuse("TrafficPolicyInstanceAlreadyExists", text)
    i = {"Id": uid(), "HostedZoneId": zone["id"], "Name": name, "at": now(), "word": "Creating"}
    i.update(pick(p, "TTL", "TrafficPolicyId", "TrafficPolicyVersion"), TrafficPolicyType=policy["Type"])
    things("instance")[i["Id"]] = i
    write_instance(i, policy)
    return {"TrafficPolicyInstance": shown_instance(i), "Location": place("trafficpolicyinstance/" + i["Id"])}


@instead(DNS, "GetTrafficPolicyInstance")
def get_instance(call):
    return {"TrafficPolicyInstance": shown_instance(find_instance(asked(call)["Id"]))}


@instead(DNS, "UpdateTrafficPolicyInstance")
def update_instance(call):
    p = asked(call)
    i = find_instance(p["Id"])
    policy = find_policy(p, "TrafficPolicyId", "TrafficPolicyVersion")
    if policy["Type"] != i["TrafficPolicyType"]:
        text = "You tried to update a traffic policy instance by using a traffic policy version that has a different DNS type"
        raise Refuse("ConflictingTypes", text + " than the current type for the instance.")
    i.update(pick(p, "TTL", "TrafficPolicyId", "TrafficPolicyVersion"), at=now(), word="Updating")
    write_instance(i, policy)
    return {"TrafficPolicyInstance": shown_instance(i)}


@instead(DNS, "DeleteTrafficPolicyInstance")
def delete_instance(call):
    i = find_instance(asked(call)["Id"])
    zone = things("zone")[i["HostedZoneId"]]
    zone["records"] = [r for r in zone["records"] if r.get("TrafficPolicyInstanceId") != i["Id"]]
    del things("instance")[i["Id"]]
    return {}


@instead(DNS, "GetTrafficPolicyInstanceCount")
def count_instances(call):
    return {"TrafficPolicyInstanceCount": len(things("instance"))}


@instead(
    DNS, "ListTrafficPolicyInstances", "ListTrafficPolicyInstancesByHostedZone", "ListTrafficPolicyInstancesByPolicy"
)
def list_instances(call):
    p, found = asked(call), [shown_instance(i) for i in things("instance").values()]
    if call.operation.endswith("Zone"):
        zone = find_zone(p["HostedZoneId"])["id"]
        found = [i for i in found if i["HostedZoneId"] == zone]
    if call.operation.endswith("Policy"):
        find_policy(p, "TrafficPolicyId", "TrafficPolicyVersion")
        found = [i for i in found if all(i[k] == p[k] for k in ("TrafficPolicyId", "TrafficPolicyVersion"))]
    found.sort(key=lambda i: (i["HostedZoneId"], order(i["Name"]), i["TrafficPolicyType"]))
    size = int(p.get("MaxItems") or 100)
    if p.get("TrafficPolicyInstanceNameMarker"):
        names = [i["Name"] for i in found]
        found = found[names.index(p["TrafficPolicyInstanceNameMarker"]) :]
    out = {"TrafficPolicyInstances": found[:size], "IsTruncated": len(found) > size, "MaxItems": str(size)}
    if out["IsTruncated"]:
        n = found[size]
        out.update(TrafficPolicyInstanceNameMarker=n["Name"], TrafficPolicyInstanceTypeMarker=n["TrafficPolicyType"])
        if not call.operation.endswith("Zone"):
            out["HostedZoneIdMarker"] = n["HostedZoneId"]
    return out
