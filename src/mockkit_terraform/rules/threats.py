"""GuardDuty: detectors and their features, filters, lists of addresses, members, the organization and malware plans.

Compared with recordings of real AWS, except where a line says "from the documentation".
"""

import json
import secrets
from urllib.parse import parse_qsl, unquote, urlsplit

from moto.iam.models import iam_backends

from ..layer import ACCOUNT, Refuse, backend, instead, now
from ..shelves import SHELVES, page, pick, shelf, short_id, since, tidy

SERVICE = "guardduty"
ON, OFF = "ENABLED", "DISABLED"
BUILD = 1  # seconds until a list or a destination works. On AWS often longer
SEEN = 60  # seconds that a deleted list can still be read, with the status DELETED

NOT_YOURS = "The request is rejected because the input detectorId is not owned by the current account."
NOTHING = "The request is rejected since no such resource found."
INVALID = "The request is rejected because the one or more input parameters have invalid values."

BASIC = ("CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS")
AGENTS = ("EKS_ADDON_MANAGEMENT", "ECS_FARGATE_AGENT_MANAGEMENT", "EC2_AGENT_MANAGEMENT")
FEATURES = [  # name, on in a new detector, its parts
    *((n, ON, ()) for n in BASIC),
    ("S3_DATA_EVENTS", ON, ()),
    ("EKS_AUDIT_LOGS", ON, ()),
    ("EBS_MALWARE_PROTECTION", ON, ()),
    ("RDS_LOGIN_EVENTS", ON, ("RDS_DATA_RISK",)),
    ("AI_PROTECTION", OFF, ()),
    ("AI_ANALYST", OFF, ()),
    ("EKS_RUNTIME_MONITORING", OFF, AGENTS[:1]),
    ("LAMBDA_NETWORK_LOGS", ON, ()),
    ("RUNTIME_MONITORING", OFF, AGENTS),
]
OLD_NAMES = {  # the settings of before there were features
    "S3_DATA_EVENTS": ("S3Logs",),
    "EKS_AUDIT_LOGS": ("Kubernetes", "AuditLogs"),
    "EBS_MALWARE_PROTECTION": ("MalwareProtection", "ScanEc2InstanceWithFindings", "EbsVolumes"),
}


# --- requests ---------------------------------------------------------------------------------------------------------


def read(shape, value):
    """The request with the names of boto3: findingCriteria becomes FindingCriteria."""
    if shape.type_name == "structure":
        names = {m.serialization.get("name", n): (n, m) for n, m in shape.members.items()}
        return {names[k][0]: read(names[k][1], v) for k, v in value.items() if k in names and v is not None}
    if shape.type_name == "list":
        return [read(shape.member, v) for v in value]
    if shape.type_name == "map":
        return {k: read(shape.value, v) for k, v in value.items()}
    return value


def asked(call):
    return read(call.model.operation_model(call.operation).input_shape, call.params)


def bad(message):
    return Refuse("BadRequestException", message, 400)


def who(call):
    """The account that asks: a provider with assume_role can work in another one."""
    key = call.headers["authorization"].split("Credential=")[1].split("/")[0]
    return next((a for a, state in list(iam_backends.items()) if key in state["aws"].access_keys), ACCOUNT)


def own(call, kind, account=None):
    return shelf(call, f"{account or who(call)} {kind}")


def detector(call):
    d = own(call, "detector").get(call.uri["DetectorId"])
    if d is None:
        raise bad(NOT_YOURS)
    return d


def listed(call, key, items):
    """Terraform and boto3 send the number of a page as maxResults."""
    call.params.update({"NextToken": call.params.get("nextToken"), "MaxResults": call.params.get("maxResults")})
    items, more = page(call, list(items), "MaxResults")
    return {key: items, **more}


# --- detectors --------------------------------------------------------------------------------------------------------


def features(skip=(), word="Status", off=OFF, states=True):
    return {
        n: {
            "Name": n,
            word: on if states else off,
            "UpdatedAt": now(),
            "AdditionalConfiguration": {p: {"Name": p, word: on if states else off, "UpdatedAt": now()} for p in parts},
        }
        for n, on, parts in FEATURES
        if n not in skip
    }


def switched(things, wanted, word="Status"):
    """The settings that were asked for. The others stay."""
    names = {w["Name"] for w in wanted}
    # from the documentation: both ways to watch a running program together are an error
    if word == "Status" and {"EKS_RUNTIME_MONITORING", "RUNTIME_MONITORING"} <= names:
        raise bad(INVALID)  # words not checked
    for w in wanted:
        thing = things.get(w["Name"])
        if thing is None:
            raise bad(INVALID)
        thing.update({word: w.get(word, thing[word]), "UpdatedAt": now()})
        for p in w.get("AdditionalConfiguration") or []:
            part = thing["AdditionalConfiguration"].get(p["Name"])
            if part is None:
                raise bad(INVALID)
            part.update({word: p.get(word, part[word]), "UpdatedAt": now()})


def shown(things, times=True):
    out = []
    for f in things.values():
        parts = [
            {k: v for k, v in p.items() if times or k != "UpdatedAt"} for p in f["AdditionalConfiguration"].values()
        ]
        one = {k: v for k, v in f.items() if k != "AdditionalConfiguration" and (times or k != "UpdatedAt")}
        out.append({**one, "AdditionalConfiguration": parts} if parts else one)
    return out


def from_old(sources, word="Enable", new="Status", on=ON, off=OFF):
    """The old settings as features."""
    out = []
    for name, way in OLD_NAMES.items():
        x = sources or {}
        for step in way:
            x = x.get(step) if isinstance(x, dict) else None
        x = x.get(word) if isinstance(x, dict) else x
        if x is not None:
            out.append({"Name": name, new: on if x else off})
    return out


def as_old(things, account):
    state = {n: {"Status": f["Status"]} for n, f in things.items()}
    role = "malware-protection.guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDutyMalwareProtection"
    basic = {"Status": ON}
    return {
        "CloudTrail": state.get("CLOUD_TRAIL", basic),
        "DNSLogs": state.get("DNS_LOGS", basic),
        "FlowLogs": state.get("FLOW_LOGS", basic),
        "S3Logs": state["S3_DATA_EVENTS"],
        "Kubernetes": {"AuditLogs": state["EKS_AUDIT_LOGS"]},
        "MalwareProtection": {
            "ScanEc2InstanceWithFindings": {"EbsVolumes": state["EBS_MALWARE_PROTECTION"]},
            "ServiceRole": f"arn:aws:iam::{account}:role/aws-service-role/{role}",
        },
    }


@instead(SERVICE, "CreateDetector")
def create_detector(call):
    p, there = asked(call), own(call, "detector")
    if there:
        raise bad("The request is rejected because a detector already exists for the current account.")
    d = {
        "id": secrets.token_hex(16),
        "enabled": p["Enable"],
        "every": p.get("FindingPublishingFrequency") or "SIX_HOURS",
        "features": features(),
        "tags": p.get("Tags") or {},
        "born": now(),
        "changed": now(),
        "kept": {},  # filters, lists and destinations
        "members": {},
        "organization": None,
        "admin": None,
        "findings": {},
        "scan": {"EbsSnapshotPreservation": "NO_RETENTION"},
    }
    switched(d["features"], from_old(p.get("DataSources")) + (p.get("Features") or []))
    there[d["id"]] = d
    return {"DetectorId": d["id"]}


def moment(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03}Z"


@instead(SERVICE, "GetDetector")
def get_detector(call):
    d, account = detector(call), who(call)
    role = "guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty"
    return {
        "CreatedAt": moment(d["born"]),
        "UpdatedAt": moment(d["changed"]),
        "FindingPublishingFrequency": d["every"],
        "ServiceRole": f"arn:aws:iam::{account}:role/aws-service-role/{role}",
        "Status": ON if d["enabled"] else OFF,
        "DataSources": as_old(d["features"], account),
        "Tags": d["tags"],
        "Features": shown(d["features"]),
    }


@instead(SERVICE, "UpdateDetector")
def update_detector(call):
    d, p = detector(call), asked(call)
    switched(d["features"], from_old(p.get("DataSources")) + (p.get("Features") or []))
    d["enabled"] = p.get("Enable", d["enabled"])
    d["every"] = p.get("FindingPublishingFrequency") or d["every"]
    d["changed"] = now()
    return {}


@instead(SERVICE, "DeleteDetector")
def delete_detector(call):
    d = detector(call)
    if any(m["status"] in ("Invited", "Enabled", "Disabled") for m in d["members"].values()):
        raise bad(
            "The request is rejected because the current account cannot delete detector "
            "while it has invited or associated members."
        )
    del own(call, "detector")[d["id"]]
    return {}


@instead(SERVICE, "ListDetectors")
def list_detectors(call):
    return listed(call, "DetectorIds", own(call, "detector"))


# --- filters ----------------------------------------------------------------------------------------------------------

BOTH = {  # AWS answers with the old and the new name of a comparison
    "Eq": "Equals",
    "Neq": "NotEquals",
    "Gt": "GreaterThan",
    "Gte": "GreaterThanOrEqual",
    "Lt": "LessThan",
    "Lte": "LessThanOrEqual",
}


def criteria(p):
    out = {}
    for field, c in (p["FindingCriteria"].get("Criterion") or {}).items():
        out[field] = pick(c, "Matches", "NotMatches")
        for old, new in BOTH.items():
            v = c.get(new, c.get(old))
            if v is not None:
                out[field][new] = v
            if v is not None and (isinstance(v, list) or abs(v) < 2**31):  # the old fields are too small for a time
                out[field][old] = v
    return {"Criterion": out}


def kept(call, kind, id_, message=NOTHING):
    """A filter, a list or a destination of this detector."""
    x = detector(call)["kept"].get((kind, id_))
    if x is None:
        raise bad(message)
    return x


@instead(SERVICE, "CreateFilter")
def create_filter(call):
    d, p = detector(call), asked(call)
    if ("filter", p["Name"]) in d["kept"]:
        # words not checked
        raise bad("The request is rejected because a filter with the given name already exists.")
    d["kept"]["filter", p["Name"]] = {
        "Name": p["Name"],
        "Description": p.get("Description") or "",
        "Action": p.get("Action") or "NOOP",
        "Rank": p.get("Rank") or 1,
        "FindingCriteria": criteria(p),
        "Tags": p.get("Tags") or {},
        "CreatedAt": now(),
        "UpdatedAt": now(),
        "Version": 1,
    }
    return {"Name": p["Name"]}


@instead(SERVICE, "GetFilter")
def get_filter(call):
    return kept(call, "filter", call.uri["FilterName"])


@instead(SERVICE, "UpdateFilter")
def update_filter(call):
    x, p = kept(call, "filter", call.uri["FilterName"]), asked(call)
    x.update(pick(p, "Description", "Action", "Rank"))
    if p.get("FindingCriteria"):
        x["FindingCriteria"] = criteria(p)
    x.update(UpdatedAt=now(), Version=x["Version"] + 1)
    return {"Name": x["Name"]}


@instead(SERVICE, "DeleteFilter")
def delete_filter(call):
    kept(call, "filter", call.uri["FilterName"])
    del detector(call)["kept"]["filter", call.uri["FilterName"]]
    return {}


@instead(SERVICE, "ListFilters")
def list_filters(call):
    return listed(call, "FilterNames", (i for k, i in detector(call)["kept"] if k == "filter"))


# --- lists of addresses and names -------------------------------------------------------------------------------------

LISTS = {  # kind: the name in the operations, in the list of all, the field of its ID, and how many there can be
    "ipset": ("IPSet", "IpSetIds", "IpSetId", 1),
    "threatintelset": ("ThreatIntelSet", "ThreatIntelSetIds", "ThreatIntelSetId", 6),
    # from the documentation
    "threatentityset": ("ThreatEntitySet", "ThreatEntitySetIds", "ThreatEntitySetId", 6),
    "trustedentityset": ("TrustedEntitySet", "TrustedEntitySetIds", "TrustedEntitySetId", 1),
}


def there_is(location):
    """Whether GuardDuty can read this file: https://s3.amazonaws.com/bucket/key and the other forms."""
    url = urlsplit(location)
    host, path = url.netloc, unquote(url.path).lstrip("/")
    if url.scheme == "s3":
        bucket, key = host, path
    elif host.startswith("s3") and host.endswith(".amazonaws.com"):
        bucket, _, key = path.partition("/")
    else:
        bucket, key = host.partition(".s3")[0], path
    found = backend("s3").buckets.get(bucket)
    return found is not None and found.keys.get(key) is not None


def state(x):
    """A list needs a moment to start, to stop and to go."""
    late = since(x["changed"]) > BUILD
    if x.get("deleted"):
        return "DELETED" if late or not x["was_active"] else "DELETE_PENDING"
    if x["active"]:
        return "ACTIVATING" if not late else "ACTIVE" if there_is(x["Location"]) else "ERROR"
    return "DEACTIVATING" if x["was_active"] and not late else "INACTIVE"


def sets(call, kind):
    d = detector(call)
    tidy(d["kept"], after=SEEN)
    return {i: x for (k, i), x in d["kept"].items() if k == kind}


def set_rules(kind, word, plural, id_name, most):
    def create(call):
        d, p = detector(call), asked(call)
        if sum(not x.get("deleted") for x in sets(call, kind).values()) >= most:
            # words not checked
            raise bad(f"The request is rejected because the maximum number of {word}s has been exceeded: {most}.")
        id_ = secrets.token_hex(16)
        d["kept"][kind, id_] = {
            **pick(p, "Name", "Format", "Location", "ExpectedBucketOwner"),
            "Tags": p.get("Tags") or {},
            "active": p["Activate"],
            "was_active": False,
            "born": now(),
            "changed": now(),
        }
        return {id_name: id_}

    def find(call, gone=False):
        x = sets(call, kind).get(call.uri[id_name])
        if x is None or x.get("deleted") and not gone:
            raise bad(NOTHING)
        return x

    def get(call):
        x = find(call, True)
        out = {**pick(x, "Name", "Format", "Location", "ExpectedBucketOwner", "Tags"), "Status": state(x)}
        if "entity" in kind:
            out.update(CreatedAt=x["born"], UpdatedAt=x["changed"])
            if out["Status"] == "ERROR":
                out["ErrorDetails"] = "The file at the location cannot be read."  # words not checked
        return out

    def update(call):
        x, p = find(call), asked(call)
        x.update(pick(p, "Name", "Location", "ExpectedBucketOwner"))
        x.update(was_active=x["active"], active=p.get("Activate", x["active"]), changed=now())
        return {}

    def delete(call):
        x = find(call)
        x.update(was_active=x["active"], deleted=now(), changed=now(), Tags={})
        return {}

    def all_(call):
        return listed(call, plural, (i for i, x in sets(call, kind).items() if not x.get("deleted")))

    for verb, f in {"Create": create, "Get": get, "Update": update, "Delete": delete}.items():
        instead(SERVICE, verb + word)(f)
    instead(SERVICE, "List" + word + "s")(all_)


for kind_, (word_, plural_, id_name_, most_) in LISTS.items():
    set_rules(kind_, word_, plural_, id_name_, most_)


# from the documentation: all below here


# --- where findings are written ---------------------------------------------------------------------------------------


def may_write(call, places):
    """The bucket and the key must exist, and their policies must let GuardDuty in."""
    bucket = backend("s3").buckets.get(places["DestinationArn"].split(":::")[-1].split("/")[0])
    key = backend("kms", call.region).keys.get((places.get("KmsKeyArn") or "").split("/")[-1])
    policies = [str(bucket.policy or "") if bucket else "", str(key.policy or "") if key else ""]
    if bucket and isinstance(bucket.policy, bytes):
        policies[0] = bucket.policy.decode()
    if not all(SERVICE + ".amazonaws.com" in p for p in policies):
        # words not checked
        raise bad(
            "The request failed because the GuardDuty service principal does not have permission to the KMS key or the "
            "resource specified by the destinationArn parameter. Refer to the KMS key or destination resource's policy "
            "and update permissions as needed."
        )


@instead(SERVICE, "CreatePublishingDestination")
def create_destination(call):
    d, p = detector(call), asked(call)
    places = p["DestinationProperties"]
    may_write(call, places)
    if any(k == "destination" and x["DestinationType"] == p["DestinationType"] for (k, _), x in d["kept"].items()):
        # words not checked
        raise bad("The request failed because a publishing destination of this type already exists.")
    id_ = secrets.token_hex(16)
    d["kept"]["destination", id_] = {
        "DestinationId": id_,
        "DestinationType": p["DestinationType"],
        "DestinationProperties": places,
        "Tags": p.get("Tags") or {},
        "changed": now(),
    }
    return {"DestinationId": id_}


def destination(call):
    return kept(call, "destination", call.uri["DestinationId"], INVALID)


def publishing(x):
    return "PUBLISHING" if since(x["changed"]) > BUILD else "PENDING_VERIFICATION"


@instead(SERVICE, "DescribePublishingDestination")
def describe_destination(call):
    x = destination(call)
    out = {k: v for k, v in x.items() if k != "changed"}
    return {**out, "Status": publishing(x), "PublishingFailureStartTimestamp": 0}


@instead(SERVICE, "UpdatePublishingDestination")
def update_destination(call):
    x = destination(call)
    places = {**x["DestinationProperties"], **(asked(call).get("DestinationProperties") or {})}
    may_write(call, places)
    x.update(DestinationProperties=places, changed=now())
    return {}


@instead(SERVICE, "DeletePublishingDestination")
def delete_destination(call):
    destination(call)
    del detector(call)["kept"]["destination", call.uri["DestinationId"]]
    return {}


@instead(SERVICE, "ListPublishingDestinations")
def list_destinations(call):
    things = [x for (k, _), x in detector(call)["kept"].items() if k == "destination"]
    return listed(
        call,
        "Destinations",
        ({**pick(x, "DestinationId", "DestinationType"), "Status": publishing(x)} for x in things),
    )


# --- members ----------------------------------------------------------------------------------------------------------


def leads(call):
    """Whether this account looks after GuardDuty for the organization."""
    return who(call) in shelf(call, "administrators")


def unprocessed(ids, reason):
    return [{"AccountId": i, "Result": reason} for i in ids]


def chosen(call):
    """The members that were asked for, and an answer about the accounts that are none."""
    members, ids = detector(call)["members"], asked(call)["AccountIds"]
    # words not checked
    reason = "The request is rejected because the given account ID is not an associated member."
    return [members[i] for i in ids if i in members], unprocessed([i for i in ids if i not in members], reason)


def for_members(call, change):
    found, no = chosen(call)
    for m in found:
        change(m)
        m["changed"] = now()
    return {"UnprocessedAccounts": no}


@instead(SERVICE, "CreateMembers")
def create_members(call):
    d, me, no = detector(call), who(call), []
    for a in asked(call)["AccountDetails"]:
        if a["AccountId"] == me:
            # words not checked
            no += unprocessed([me], "The request is rejected because the current account cannot be its own member.")
        elif a["AccountId"] not in d["members"]:
            d["members"][a["AccountId"]] = {
                "id": a["AccountId"],
                "email": a["Email"],
                "status": "Enabled" if leads(call) else "Created",
                "changed": now(),
                "invited": None,
                "features": features(BASIC, states=False),
            }
    return {"UnprocessedAccounts": no}


@instead(SERVICE, "InviteMembers")
def invite(call):
    def one(m):
        if m["status"] != "Enabled":
            m.update(status="Invited", invited=now(), invitation=secrets.token_hex(16))

    return for_members(call, one)


def member(call, m):
    d, me = detector(call), who(call)
    out = {
        "AccountId": m["id"],
        "MasterId": me,
        "AdministratorId": me,
        "Email": m["email"],
        "RelationshipStatus": m["status"],
        "UpdatedAt": moment(m["changed"]),
    }
    if m["status"] == "Enabled":
        out["DetectorId"] = next(iter(own(call, "detector", m["id"])), d["id"])
    return {**out, "InvitedAt": moment(m["invited"])} if m["invited"] else out


@instead(SERVICE, "GetMembers")
def get_members(call):
    found, no = chosen(call)
    return {"Members": [member(call, m) for m in found], "UnprocessedAccounts": no}


@instead(SERVICE, "ListMembers")
def list_members(call):
    only = str(call.params.get("onlyAssociated", "true")).lower() != "false"
    things = detector(call)["members"].values()
    return listed(
        call,
        "Members",
        [member(call, m) for m in things if not only or m["status"] not in ("Created", "Removed", "Resigned")],
    )


def leave(call, id_, gone):
    """The other account does not see its administrator any more."""
    for d in own(call, "detector", id_).values():
        if d["admin"] and d["admin"]["AccountId"] == who(call):
            d["admin"] = None
    if gone:
        detector(call)["members"].pop(id_, None)


@instead(SERVICE, "DisassociateMembers")
def disassociate(call):
    def one(m):
        m.update(status="Removed", invited=None)
        leave(call, m["id"], False)

    return for_members(call, one)


@instead(SERVICE, "DeleteMembers")
def delete_members(call):
    return for_members(call, lambda m: leave(call, m["id"], True))


@instead(SERVICE, "StartMonitoringMembers")
def start_members(call):
    return for_members(call, lambda m: m.update(status="Enabled"))


@instead(SERVICE, "StopMonitoringMembers")
def stop_members(call):
    return for_members(call, lambda m: m.update(status="Disabled"))


@instead(SERVICE, "UpdateMemberDetectors")
def update_member_detectors(call):
    p = asked(call)
    wanted = from_old(p.get("DataSources")) + (p.get("Features") or [])
    return for_members(call, lambda m: switched(m["features"], wanted))


@instead(SERVICE, "GetMemberDetectors")
def get_member_detectors(call):
    found, no = chosen(call)
    out = [
        {"AccountId": m["id"], "DataSources": as_old(m["features"], m["id"]), "Features": shown(m["features"])}
        for m in found
    ]
    return {"MemberDataSourceConfigurations": out, "UnprocessedAccounts": no}


# --- the other side: an account that was invited ----------------------------------------------------------------------


def invitations(call):
    """(who invites, the member there) for each invitation to this account."""
    me = who(call)
    for (service, region, kind), things in list(SHELVES.items()):
        if service == SERVICE and region == call.region and str(kind).endswith(" detector"):
            for d in things.values():
                m = d["members"].get(me)
                if m and m["status"] == "Invited":
                    yield kind.split()[0], m


def invitation(admin, m):
    return {
        "AccountId": admin,
        "InvitationId": m["invitation"],
        "RelationshipStatus": m["status"],
        "InvitedAt": moment(m["invited"]),
    }


@instead(SERVICE, "ListInvitations")
def list_invitations(call):
    return listed(call, "Invitations", (invitation(a, m) for a, m in invitations(call)))


@instead(SERVICE, "GetInvitationsCount")
def count_invitations(call):
    return {"InvitationsCount": len(list(invitations(call)))}


@instead(SERVICE, "AcceptInvitation", "AcceptAdministratorInvitation")
def accept(call):
    d, p = detector(call), asked(call)
    for admin, m in invitations(call):
        if admin == p.get("MasterId", p.get("AdministratorId")) and m["invitation"] == p["InvitationId"]:
            m.update(status="Enabled", changed=now())
            d["admin"] = invitation(admin, m)
            return {}
    # words not checked
    raise bad("The request is rejected because the invitation ID is not valid for the current account.")


@instead(SERVICE, "DeclineInvitations", "DeleteInvitations")
def decline(call):
    ids = asked(call)["AccountIds"]
    found = {a: m for a, m in invitations(call) if a in ids}
    for m in found.values():
        m.update(status="Resigned", invited=None, changed=now())
    # words not checked
    return {"UnprocessedAccounts": unprocessed([i for i in ids if i not in found], "There is no such invitation.")}


@instead(SERVICE, "GetMasterAccount", "GetAdministratorAccount")
def administrator(call):
    d = detector(call)
    return {"Master" if "Master" in call.operation else "Administrator": d["admin"]} if d["admin"] else {}


@instead(SERVICE, "DisassociateFromMasterAccount", "DisassociateFromAdministratorAccount")
def resign(call):
    d = detector(call)
    if d["admin"]:
        for other in own(call, "detector", d["admin"]["AccountId"]).values():
            if who(call) in other["members"]:
                other["members"][who(call)].update(status="Resigned", invited=None, changed=now())
        d["admin"] = None
    return {}


# --- the organization -------------------------------------------------------------------------------------------------


@instead(SERVICE, "EnableOrganizationAdminAccount")
def enable_administrator(call):
    """AWS also asks for an organization that trusts GuardDuty. That is often made elsewhere, so it is not checked."""
    there, id_ = shelf(call, "administrators"), asked(call)["AdminAccountId"]
    if there:
        # words not checked
        raise bad("The request failed because an account is already enabled as the GuardDuty delegated administrator.")
    there[id_] = {"AdminAccountId": id_, "AdminStatus": ON}
    return {}


@instead(SERVICE, "ListOrganizationAdminAccounts")
def list_administrators(call):
    return listed(call, "AdminAccounts", shelf(call, "administrators").values())


@instead(SERVICE, "DisableOrganizationAdminAccount")
def disable_administrator(call):
    if shelf(call, "administrators").pop(asked(call)["AdminAccountId"], None) is None:
        raise bad(
            "The request failed because the delegated administrator account has already been disabled "
            "and/or GuardDuty protection has been disabled."
        )
    return {}


def organization(call):
    d = detector(call)
    if d["organization"] is None:
        d["organization"] = {
            "all": "NONE",
            "features": features((*BASIC, "AI_ANALYST"), "AutoEnable", "NONE", states=False),
        }
    return d["organization"]


@instead(SERVICE, "DescribeOrganizationConfiguration")
def describe_organization(call):
    o = organization(call)
    auto = {n: {"AutoEnable": f["AutoEnable"] != "NONE"} for n, f in o["features"].items()}
    return {
        "AutoEnable": o["all"] != "NONE",
        "AutoEnableOrganizationMembers": o["all"],
        "MemberAccountLimitReached": False,
        "DataSources": {
            "S3Logs": auto["S3_DATA_EVENTS"],
            "Kubernetes": {"AuditLogs": auto["EKS_AUDIT_LOGS"]},
            "MalwareProtection": {"ScanEc2InstanceWithFindings": {"EbsVolumes": auto["EBS_MALWARE_PROTECTION"]}},
        },
        "Features": shown(o["features"], times=False),
    }


@instead(SERVICE, "UpdateOrganizationConfiguration")
def update_organization(call):
    o, p = organization(call), asked(call)
    old = from_old(p.get("DataSources"), "AutoEnable", "AutoEnable", "NEW", "NONE")
    switched(o["features"], old + (p.get("Features") or []), "AutoEnable")
    if "AutoEnable" in p:
        o["all"] = "NEW" if p["AutoEnable"] else "NONE"
    o["all"] = p.get("AutoEnableOrganizationMembers") or o["all"]
    return {}


# --- malware protection for buckets -----------------------------------------------------------------------------------


def role_exists(arn):
    """A role of another account cannot be looked up."""
    if arn.split(":")[4] == ACCOUNT and all(r.arn != arn for r in backend("iam").roles.values()):
        # words not checked
        raise bad("The request was rejected because the specified IAM role cannot be assumed by GuardDuty.")


def plan(call):
    x = own(call, "plan").get(call.uri["MalwareProtectionPlanId"])
    if x is None:
        # words not checked
        raise Refuse("ResourceNotFoundException", "The requested resource can't be found.", 404)
    return x


@instead(SERVICE, "CreateMalwareProtectionPlan")
def create_plan(call):
    p = asked(call)
    role_exists(p["Role"])
    bucket = p["ProtectedResource"]["S3Bucket"]
    if bucket["BucketName"] not in backend("s3").buckets:
        # words not checked
        raise Refuse("ResourceNotFoundException", "The specified bucket does not exist.", 404)
    if any(
        x["ProtectedResource"]["S3Bucket"]["BucketName"] == bucket["BucketName"] for x in own(call, "plan").values()
    ):
        # words not checked
        raise Refuse("ConflictException", "A Malware Protection plan already exists for this bucket.", 409)
    id_ = short_id(20)
    own(call, "plan")[id_] = {
        "Arn": f"arn:aws:guardduty:{call.region}:{who(call)}:malware-protection-plan/{id_}",
        "Role": p["Role"],
        "ProtectedResource": {"S3Bucket": {"ObjectPrefixes": [], **bucket}},
        "Actions": p.get("Actions") or {"Tagging": {"Status": OFF}},
        "CreatedAt": now(),
        "Status": "ACTIVE",
        "StatusReasons": [],
        "Tags": p.get("Tags") or {},
    }
    return {"MalwareProtectionPlanId": id_}


@instead(SERVICE, "GetMalwareProtectionPlan")
def get_plan(call):
    return plan(call)


@instead(SERVICE, "UpdateMalwareProtectionPlan")
def update_plan(call):
    x, p = plan(call), asked(call)
    if p.get("Role"):
        role_exists(p["Role"])
    x.update(pick(p, "Role", "Actions"))
    prefixes = ((p.get("ProtectedResource") or {}).get("S3Bucket") or {}).get("ObjectPrefixes")
    if prefixes is not None:
        x["ProtectedResource"]["S3Bucket"]["ObjectPrefixes"] = prefixes
    return {}


@instead(SERVICE, "DeleteMalwareProtectionPlan")
def delete_plan(call):
    plan(call)
    del own(call, "plan")[call.uri["MalwareProtectionPlanId"]]
    return {}


@instead(SERVICE, "ListMalwareProtectionPlans")
def list_plans(call):
    return listed(call, "MalwareProtectionPlans", ({"MalwareProtectionPlanId": i} for i in own(call, "plan")))


@instead(SERVICE, "GetMalwareScanSettings")
def get_scan(call):
    return detector(call)["scan"]


@instead(SERVICE, "UpdateMalwareScanSettings")
def update_scan(call):
    detector(call)["scan"].update(pick(asked(call), "ScanResourceCriteria", "EbsSnapshotPreservation"))
    return {}


# --- tags -------------------------------------------------------------------------------------------------------------


def with_tags(call):
    """The thing behind arn:aws:guardduty:region:account:detector/id/filter/name."""
    parts = unquote(call.uri["ResourceArn"]).split(":", 5)[-1].split("/", 3)
    found = own(call, "plan").get(parts[1]) if parts[0] == "malware-protection-plan" else None
    d = own(call, "detector").get(parts[1]) if parts[0] == "detector" and len(parts) > 1 else None
    if d and len(parts) == 2:
        return d
    if d and len(parts) == 4:
        found = d["kept"].get((parts[2].replace("publishingdestination", "destination"), parts[3]))
    if found is None:
        raise bad(NOTHING)
    return found


def tag_field(x):
    return "tags" if "tags" in x else "Tags"


@instead(SERVICE, "ListTagsForResource")
def list_tags(call):
    x = with_tags(call)
    return {"Tags": x[tag_field(x)]}


@instead(SERVICE, "TagResource")
def tag(call):
    x = with_tags(call)
    x[tag_field(x)].update(asked(call)["Tags"])
    return {}


@instead(SERVICE, "UntagResource")
def untag(call):
    x = with_tags(call)
    for k, v in parse_qsl(urlsplit(call.path).query, keep_blank_values=True):
        if k == "tagKeys":
            x[tag_field(x)].pop(v, None)
    return {}


# --- findings: only the samples ---------------------------------------------------------------------------------------


@instead(SERVICE, "CreateSampleFindings")
def samples(call):
    d, account = detector(call), who(call)
    for type_ in asked(call).get("FindingTypes") or ["Recon:EC2/PortProbeUnprotectedPort"]:
        id_, t = secrets.token_hex(16), moment(now())
        d["findings"][id_] = {
            "AccountId": account,
            "Arn": f"arn:aws:guardduty:{call.region}:{account}:detector/{d['id']}/finding/{id_}",
            "CreatedAt": t,
            "UpdatedAt": t,
            "Id": id_,
            "Partition": "aws",
            "Region": call.region,
            "Resource": {"ResourceType": "Instance"},
            "SchemaVersion": "2.0",
            "Service": {"Archived": False, "Count": 1, "DetectorId": d["id"], "ServiceName": SERVICE},
            "Severity": 5,
            "Title": "[SAMPLE] " + type_,
            "Description": "[SAMPLE] " + type_,
            "Type": type_,
        }
    return {}


@instead(SERVICE, "ListFindings")
def list_findings(call):
    wanted = ((asked(call).get("FindingCriteria") or {}).get("Criterion") or {}).get("service.archived") or {}
    archived = [json.loads(str(v).lower()) for v in wanted.get("Equals", wanted.get("Eq")) or []]
    things = detector(call)["findings"].items()
    return listed(call, "FindingIds", [i for i, f in things if not archived or f["Service"]["Archived"] in archived])


@instead(SERVICE, "GetFindings")
def get_findings(call):
    things = detector(call)["findings"]
    return {"Findings": [things[i] for i in asked(call)["FindingIds"] if i in things]}


@instead(SERVICE, "ArchiveFindings", "UnarchiveFindings")
def archive(call):
    things = detector(call)["findings"]
    for i in asked(call)["FindingIds"]:
        if i in things:
            things[i]["Service"]["Archived"] = call.operation == "ArchiveFindings"
    return {}
