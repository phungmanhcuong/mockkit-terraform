"""VPC Lattice: services that find each other, the networks between them, and ways to resources in other networks.

Compared with recordings of real AWS, except where a line says "from the documentation".
Everything lives on a shelf as one dictionary with the names of the API. Names with _ are for this file only.
"""

import ipaddress
import json
import re
import secrets
import zlib
from urllib.parse import parse_qsl

from ..layer import ACCOUNT, Refuse, after, backend, instead, now
from ..shelves import SHELVES, arn, deepcopy, page, pick, shelf, short_id, since, tidy
from .webfirewall import open_bucket

SERVICE = "vpc-lattice"
# kind: (its word in the path and in "...Identifier", start of its ID, its word in the ARN, its word in messages)
KINDS = {
    "service": ("service", "svc", "service", "Service"),
    "network": ("serviceNetwork", "sn", "servicenetwork", "ServiceNetwork"),
    "listener": ("listener", "listener", "listener", "Listener"),
    "rule": ("rule", "rule", "rule", "Rule"),
    "group": ("targetGroup", "tg", "targetgroup", "TargetGroup"),
    "in-service": ("serviceNetworkServiceAssociation", "snsa", "servicenetworkserviceassociation", "Association"),
    "in-vpc": ("serviceNetworkVpcAssociation", "snva", "servicenetworkvpcassociation", "Association"),
    "in-resource": ("serviceNetworkResourceAssociation", "snra", "servicenetworkresourceassociation", "Association"),
    "gateway": ("resourceGateway", "rgw", "resourcegateway", "ResourceGateway"),
    "resource": ("resourceConfiguration", "rcfg", "resourceconfiguration", "ResourceConfiguration"),
    "logs": ("accessLogSubscription", "als", "accesslogsubscription", "AccessLogSubscription"),
    "domain": ("domainVerification", "dv", "domainverification", "DomainVerification"),
}
FAST = {"gateway", "resource"}  # ACTIVE at once
SLOW = {"service", "group", "in-service", "in-vpc", "in-resource", "gateway", "resource"}  # those with a status
TAKES = 1  # seconds. On AWS up to a minute, a target group more
ZONES = {
    ("us-east-1", "services"): "Z0681547Z82L3THDFSCZ",
    ("us-west-2", "services"): "Z09127221KTH2CFUOHIZH",
    ("us-east-1", "resources"): "Z08285483B41F6ASEM5U1",
}


OTHER_WORDS = {
    "resource": "Resource Configuration not found: {id}",
    "gateway": "Resource not found: {id}",
    "in-resource": "Service Network Resource Association not found: {id}",
}


def short(identifier):
    """The ID of a thing that is named by its ID or by its ARN."""
    return str(identifier).rsplit("/", 1)[-1]


def things(call, kind):
    return tidy(shelf(call, kind), "_deleted", {"service": 0.1, "resource": 0}.get(kind, TAKES))


def find(call, kind, identifier=None):
    word, _, _, said = KINDS[kind]
    identifier = identifier or call.params.get(word + "Identifier")
    x = things(call, kind).get(short(identifier))
    if x is None:
        text = OTHER_WORDS.get(kind, "{said} {id} cannot be found.")
        raise Refuse("ResourceNotFoundException", text.format(said=said, id=short(identifier)))
    return x


def conflict(text):
    raise Refuse("ConflictException", text)


def invalid(text):
    raise Refuse("ValidationException", text)


def new(call, kind, fields, under=""):
    _, start, word, said = KINDS[kind]
    p, id_ = call.params, f"{start}-0{short_id(16)}"
    if "name" in p and any(
        x["name"] == p["name"] and x.get("_under", "") == under and not x.get("_deleted")
        for x in things(call, kind).values()
    ):
        conflict(f"{said} with name {p['name']} already exists.")  # words not checked
    x = {
        "id": id_,
        "arn": arn(call, f"{under}{word}/{id_}"),
        **pick(p, "name"),
        **fields,
        "tags": deepcopy(p.get("tags") or {}),
        "createdAt": now(),
        "lastUpdatedAt": now(),
        "_kind": kind,
        "_under": under,
        "_doing": "ACTIVE" if kind in FAST else "CREATE_IN_PROGRESS",
        "_since": now(),
    }
    shelf(call, kind)[id_] = x
    return show(x)


def show(x):
    """A thing as AWS shows it. The writer of the answer leaves out what this answer does not have."""
    out = {k: v for k, v in x.items() if k[0] != "_" and k != "tags"}
    if x["_kind"] in SLOW:
        busy = x.get("_deleted") or since(x["_since"]) < TAKES
        out["status"] = x["_doing"] if busy else "ACTIVE"
    return deepcopy(out)


def update(x, call, *names, busy=False):
    x.update(pick(call.params, *names))
    x["lastUpdatedAt"] = now()
    if busy:
        x["_doing"], x["_since"] = "UPDATE_IN_PROGRESS", now()
    return show(x)


def remove(call, kind, x=None):
    """Things with a status go slowly, the others at once."""
    x = x or find(call, kind)
    if kind in SLOW:
        x["_deleted"] = x.get("_deleted") or now()
        x["_doing"] = "DELETE_IN_PROGRESS"
        return show(x)
    del shelf(call, kind)[x["id"]]
    return {}


def alive(call, kind, **fields):
    return [
        x
        for x in things(call, kind).values()
        if not x.get("_deleted") and all(v is None or x.get(k) == v for k, v in fields.items())
    ]


def listed(call, items):
    items, more = page(call, items, "maxResults", "nextToken", "nextToken")
    return {"items": items, **more}


# --- service networks -------------------------------------------------------------------------------------------------


def network(call, x):
    return {
        **show(x),
        "numberOfAssociatedVPCs": len(alive(call, "in-vpc", serviceNetworkId=x["id"])),
        "numberOfAssociatedServices": len(alive(call, "in-service", serviceNetworkId=x["id"])),
        "numberOfAssociatedResourceConfigurations": len(alive(call, "in-resource", serviceNetworkId=x["id"])),
    }


@instead(SERVICE, "CreateServiceNetwork")
def create_network(call):
    p = call.params
    fields = {
        "sharingConfig": deepcopy(p.get("sharingConfig") or {"enabled": True}),
        "authType": p.get("authType") or "NONE",
    }
    return new(call, "network", fields)


@instead(SERVICE, "GetServiceNetwork")
def get_network(call):
    return network(call, find(call, "network"))


@instead(SERVICE, "DeleteServiceNetwork")
def delete_network(call):
    x = find(call, "network")
    if any(things(call, k) and any(a["serviceNetworkId"] == x["id"] for a in things(call, k).values()) for k in LINKS):
        # words not checked
        conflict(f"ServiceNetwork {x['id']} still has associations. Delete them first.")
    for logs in alive(call, "logs", resourceId=x["id"]):
        remove(call, "logs", logs)
    shelf(call, "auth").pop(x["id"], None)
    return remove(call, "network", x)


# --- services ---------------------------------------------------------------------------------------------------------


def certificate(call):
    a = call.params.get("certificateArn")
    if a and backend("acm", call.region)._certificates.get(a) is None:
        invalid(f"Certificate {a} cannot be found.")  # words not checked


def zone(region, what="services"):
    """The zone of the names of a region. Known for some, made up for the others."""
    made_up = f"Z{zlib.crc32((region + what).encode()):010d}{region.upper().replace('-', '')}"[:21]
    return ZONES.get((region, what)) or made_up


@instead(SERVICE, "CreateService")
def create_service(call):
    p = call.params
    certificate(call)
    fields = {
        "authType": p.get("authType") or "NONE",
        **pick(p, "customDomainName", "certificateArn", "idleTimeoutSeconds", "maxRequestDurationSeconds"),
    }
    out = new(call, "service", fields)
    x = shelf(call, "service")[out["id"]]
    name = f"{x['name']}-{x['id'][4:]}.7d67968.vpc-lattice-svcs.{call.region}.on.aws"
    x["dnsEntry"] = {"domainName": name, "hostedZoneId": zone(call.region)}
    return show(x)


@instead(SERVICE, "GetService")
def get_service(call):
    return show(find(call, "service"))


@instead(SERVICE, "DeleteService")
def delete_service(call):
    x = find(call, "service")
    if any(a["serviceId"] == x["id"] for a in things(call, "in-service").values()):
        # words not checked
        conflict(f"Service {x['id']} is associated with a service network. Delete the association first.")
    for kind in ("listener", "rule"):  # they go together with their service
        for y in alive(call, kind, serviceId=x["id"]):
            remove(call, kind, y)
    for logs in alive(call, "logs", resourceId=x["id"]):
        remove(call, "logs", logs)
    shelf(call, "auth").pop(x["id"], None)
    return remove(call, "service", x)


# --- listeners and their rules ----------------------------------------------------------------------------------------

PORTS = {"HTTP": 80, "HTTPS": 443, "TLS_PASSTHROUGH": 443}


def action(call, a, protocol):
    """The target groups of an action must exist. The weight is 100 if nobody says something else."""
    a = deepcopy(a)
    if a.get("fixedResponse") and a["fixedResponse"]["statusCode"] not in (404, 500):
        invalid("Provided status code is not supported.")
    for t in (a.get("forward") or {}).get("targetGroups", []):
        group = find(call, "group", t["targetGroupIdentifier"])
        if (group["config"].get("protocol") == "TCP") != (protocol == "TLS_PASSTHROUGH"):  # from the documentation
            # words not checked
            invalid(f"TargetGroup {group['id']} cannot be used with a listener of protocol {protocol}.")
        version = group["config"].get("protocolVersion")
        if version in ("HTTP2", "GRPC") and protocol == "HTTP":
            invalid(
                f"Target group {group['id']} with protocol version {version} can only be used in an HTTPS listener."
            )
        t.setdefault("weight", 100)
    return a


@instead(SERVICE, "CreateListener")
def create_listener(call):
    p, service = call.params, find(call, "service")
    port = p.get("port") or PORTS[p["protocol"]]
    if alive(call, "listener", serviceId=service["id"], port=port):
        conflict(f"Service {service['id']} already has a listener on port {port}.")  # words not checked
    fields = {
        "protocol": p["protocol"],
        "port": port,
        "serviceArn": service["arn"],
        "serviceId": service["id"],
        "defaultAction": action(call, p["defaultAction"], p["protocol"]),
    }
    return new(call, "listener", fields, f"service/{service['id']}/")


def listener(call):
    service, x = find(call, "service"), find(call, "listener")
    if x["serviceId"] != service["id"]:
        raise Refuse("ResourceNotFoundException", f"Listener {x['id']} cannot be found.")
    return x


@instead(SERVICE, "GetListener")
def get_listener(call):
    return show(listener(call))


@instead(SERVICE, "DeleteListener")
def delete_listener(call):
    x = listener(call)
    for r in alive(call, "rule", _listener=x["id"]):
        remove(call, "rule", r)
    return remove(call, "listener", x)


# from the documentation
@instead(SERVICE, "UpdateListener")
def update_listener(call):
    x = listener(call)
    x["defaultAction"] = action(call, call.params["defaultAction"], x["protocol"])
    return update(x, call)


# from the documentation
@instead(SERVICE, "ListListeners")
def list_listeners(call):
    return listed(call, [show(x) for x in alive(call, "listener", serviceId=find(call, "service")["id"])])


# --- rules of a listener: all from the documentation ------------------------------------------------------------------


def match(m):
    m = deepcopy(m)
    http = m.get("httpMatch") or {}
    if "httpMatch" in m:
        http.setdefault("headerMatches", [])
    for x in [*([http["pathMatch"]] if http.get("pathMatch") else []), *(http.get("headerMatches") or [])]:
        x.setdefault("caseSensitive", False)
    return m


def free_priority(call, x_listener, priority, but=None):
    if any(r["id"] != but for r in alive(call, "rule", _listener=x_listener, priority=priority)):
        conflict(f"Priority {priority} is already used by another rule of this listener.")  # words not checked


@instead(SERVICE, "CreateRule")
def create_rule(call):
    p, x = call.params, listener(call)
    free_priority(call, x["id"], p["priority"])
    fields = {
        "match": match(p["match"]),
        "priority": p["priority"],
        "action": action(call, p["action"], x["protocol"]),
        "isDefault": False,
        "serviceId": x["serviceId"],
        "_listener": x["id"],
    }
    return new(call, "rule", fields, f"service/{x['serviceId']}/listener/{x['id']}/")


def rule(call, identifier=None):
    x, r = listener(call), find(call, "rule", identifier)
    if r["_listener"] != x["id"]:
        raise Refuse("ResourceNotFoundException", f"Rule {r['id']} cannot be found.")
    return r


@instead(SERVICE, "GetRule")
def get_rule(call):
    """isDefault is only said in a list, and after a change."""
    out = show(rule(call))
    del out["isDefault"]
    return out


def change_rule(call, r, wish):
    if wish.get("priority"):
        free_priority(call, r["_listener"], wish["priority"], r["id"])
        r["priority"] = wish["priority"]
    if wish.get("match"):
        r["match"] = match(wish["match"])
    if wish.get("action"):
        r["action"] = action(call, wish["action"], find(call, "listener", r["_listener"])["protocol"])
    return update(r, call)


@instead(SERVICE, "UpdateRule")
def update_rule(call):
    return change_rule(call, rule(call), call.params)


@instead(SERVICE, "BatchUpdateRule")
def update_rules(call):
    good, bad = [], []
    for wish in call.params["rules"]:
        try:
            good.append(change_rule(call, rule(call, wish["ruleIdentifier"]), wish))
        except Refuse as e:
            bad.append(
                {"ruleIdentifier": wish["ruleIdentifier"], "failureCode": e.code, "failureMessage": e.message},
            )
    return {"successful": good, "unsuccessful": bad}


@instead(SERVICE, "DeleteRule")
def delete_rule(call):
    return remove(call, "rule", rule(call))


@instead(SERVICE, "ListRules")
def list_rules(call):
    x = listener(call)
    last = {"arn": x["arn"] + "/rule/default", "id": "default", "name": "default", "isDefault": True}
    rules = sorted(alive(call, "rule", _listener=x["id"]), key=lambda r: r["priority"])
    return listed(call, [*map(show, rules), {**last, **pick(x, "createdAt", "lastUpdatedAt")}])


# --- target groups ----------------------------------------------------------------------------------------------------


def check(type_, config, wish):
    """How the health of targets is checked, with the values that AWS adds."""
    return {
        # from the documentation: only on by itself for HTTP1, and not for load balancers
        "enabled": type_ != "ALB" and config.get("protocolVersion", "HTTP1") == "HTTP1",
        "protocol": config["protocol"],
        "protocolVersion": "HTTP1",
        "path": "/",
        "healthCheckIntervalSeconds": 30,
        "healthCheckTimeoutSeconds": 5,
        "healthyThresholdCount": 5,
        "unhealthyThresholdCount": 2,
        "matcher": {"httpCode": "200"},
        **{k: deepcopy(v) for k, v in wish.items() if v not in (None, 0, "") or v is False},
    }


def uses(call, group_id):
    """The services whose listeners or rules send requests to a target group."""
    found = {}
    for kind, field in (("listener", "defaultAction"), ("rule", "action")):
        for x in alive(call, kind):
            for t in (x[field].get("forward") or {}).get("targetGroups", []):
                if short(t["targetGroupIdentifier"]) == group_id:
                    found[arn(call, "service/" + x["serviceId"])] = True
    return list(found)


@instead(SERVICE, "CreateTargetGroup")
def create_group(call):
    p = call.params
    config, type_ = deepcopy(p.get("config") or {}), p["type"]
    if type_ == "LAMBDA":
        config.setdefault("lambdaEventStructureVersion", "V1")
    else:
        if not config.get("vpcIdentifier") or not config.get("protocol"):
            invalid(f"A target group of type {type_} needs a VPC, a protocol and a port.")  # words not checked
        try:
            backend("ec2", call.region).get_vpc(config["vpcIdentifier"]).id  # noqa: B018
        except Exception:
            invalid(f"VPC {config['vpcIdentifier']} cannot be found.")  # words not checked
        config = {"port": PORTS.get(config["protocol"]), "ipAddressType": "IPV4", **config}
        if config["protocol"] != "TCP":
            config.setdefault("protocolVersion", "HTTP1")
            config["healthCheck"] = check(type_, config, config.get("healthCheck") or {})
    return new(call, "group", {"type": type_, "config": config, "_targets": {}})


@instead(SERVICE, "GetTargetGroup")
def get_group(call):
    x = find(call, "group")
    return {**show(x), "serviceArns": uses(call, x["id"])}


@instead(SERVICE, "DeleteTargetGroup")
def delete_group(call):
    x = find(call, "group")
    if uses(call, x["id"]):
        # words not checked
        conflict(f"TargetGroup {x['id']} is in use by a listener or a rule.")
    if targets(x):
        conflict(f"TargetGroup {x['id']} still has registered targets.")  # words not checked
    return remove(call, "group", x)


# from the documentation
@instead(SERVICE, "UpdateTargetGroup")
def update_group(call):
    x = find(call, "group")
    if "healthCheck" not in x["config"]:  # LAMBDA and TCP
        invalid(f"Health checks are not supported for TargetGroup {x['id']}.")  # words not checked
    old, wish = x["config"]["healthCheck"], call.params["healthCheck"]
    back = {k for k, v in wish.items() if v == 0 and v is not False}  # 0 means the value of AWS again
    x["config"]["healthCheck"] = check(x["type"], x["config"], {**{k: old[k] for k in old if k not in back}, **wish})
    return update(x, call)


# from the documentation
@instead(SERVICE, "ListTargetGroups")
def list_groups(call):
    p, out = call.params, []
    for x in alive(call, "group", type=p.get("targetGroupType")):
        if p.get("vpcIdentifier") in (None, x["config"].get("vpcIdentifier")):
            out.append({**x["config"], **show(x), "serviceArns": uses(call, x["id"])})
    return listed(call, out)


# --- targets: all from the documentation ------------------------------------------------------------------------------


def targets(x):
    return tidy(x["_targets"], "drained", 0 if x["type"] == "LAMBDA" else TAKES)


def key(x, t):
    return t["id"], None if x["type"] == "LAMBDA" else t.get("port") or x["config"].get("port")


def fits(call, x, t):
    """Why a target cannot be in this group, or None."""
    id_, vpc = t["id"], x["config"].get("vpcIdentifier")
    try:
        if x["type"] == "INSTANCE":
            return None if backend("ec2", call.region).get_instance(id_).vpc_id == vpc else "is in another VPC"
        if x["type"] == "LAMBDA":
            return None if backend("lambda", call.region).get_function(id_) else "does not exist"
        if x["type"] == "ALB":
            return None if id_ in backend("elbv2", call.region).load_balancers else "does not exist"
        address = ipaddress.ip_address(id_)
        nets = [a["cidr_block"] for a in backend("ec2", call.region).get_vpc(vpc).get_cidr_block_association_set()]
        six = address.version == 6
        return None if six or any(address in ipaddress.ip_network(n) for n in nets) else "is not in the VPC"
    except Exception:
        return "does not exist"


@instead(SERVICE, "RegisterTargets")
def register(call):
    x = find(call, "group")
    for t in call.params["targets"]:
        why = fits(call, x, t)
        if why:
            invalid(f"Target {t['id']} {why}.")  # words not checked
    for t in call.params["targets"]:
        x["_targets"][key(x, t)] = {"since": now()}
    return {"successful": [point(k) for k in (key(x, t) for t in call.params["targets"])], "unsuccessful": []}


def answers(call, x, id_):
    """Is there somebody at this address of the VPC? A server of the group itself always is."""
    if x["type"] != "IP":
        return True
    cards = backend("ec2", call.region).enis.values()
    vpc = x["config"]["vpcIdentifier"]
    return any(c.private_ip_address == id_ and c.subnet.vpc_id == vpc for c in cards)


def point(k):
    return {"id": k[0], "port": k[1]} if k[1] else {"id": k[0]}


@instead(SERVICE, "DeregisterTargets")
def deregister(call):
    x, good, bad = find(call, "group"), [], []
    for t in call.params["targets"]:
        there = x["_targets"].get(key(x, t))
        if there is None:
            bad.append({**point(key(x, t)), "failureCode": "TargetNotFound", "failureMessage": "Target not found"})
            continue
        there["drained"] = now()
        good.append(point(key(x, t)))
    return {"successful": good, "unsuccessful": bad}


@instead(SERVICE, "ListTargets")
def list_targets(call):
    x = find(call, "group")
    asked = [key(x, t) for t in call.params.get("targets") or []]
    used, out = uses(call, x["id"]), []
    checked = (x["config"].get("healthCheck") or {}).get("enabled")
    for k, t in targets(x).items():
        if asked and k not in asked:
            continue
        if t.get("drained"):
            state = {"status": "DRAINING", "reasonCode": "TargetDeregistering"}
        elif x["type"] == "LAMBDA":
            state = {"status": "UNAVAILABLE", "reasonCode": "HealthCheckNotSupported"}
        elif not used:
            state = {"status": "UNUSED", "reasonCode": "TargetGroupNotInUse"}
        elif not checked:
            state = {"status": "UNAVAILABLE", "reasonCode": "HealthCheckNotConfigured"}
        elif since(t["since"]) < TAKES:
            state = {"status": "INITIAL", "reasonCode": "InitialHealthChecking"}
        elif answers(call, x, k[0]):
            state = {"status": "HEALTHY"}  # from the documentation
        else:
            state = {"status": "UNHEALTHY", "reasonCode": "ConnectionTimeout"}
        out.append({**point(k), **state})
    return listed(call, out)


# --- associations -----------------------------------------------------------------------------------------------------

LINKS = {"in-service": "service", "in-vpc": None, "in-resource": "resource"}


def of_network(call):
    x = find(call, "network")
    return x, {
        "createdBy": ACCOUNT,
        "serviceNetworkId": x["id"],
        "serviceNetworkName": x["name"],
        "serviceNetworkArn": x["arn"],
    }


@instead(SERVICE, "CreateServiceNetworkServiceAssociation")
def join_service(call):
    s = find(call, "service")
    net, fields = of_network(call)
    if alive(call, "in-service", serviceNetworkId=net["id"], serviceId=s["id"]):
        # words not checked
        conflict(f"Service {s['id']} is already associated with ServiceNetwork {net['id']}.")
    fields.update(serviceId=s["id"], serviceName=s["name"], serviceArn=s["arn"], dnsEntry=s["dnsEntry"])
    return new(call, "in-service", {**fields, **pick(s, "customDomainName")})


@instead(SERVICE, "CreateServiceNetworkVpcAssociation")
def join_vpc(call):
    p = call.params
    net, fields = of_network(call)
    vpc = p["vpcIdentifier"]
    try:
        backend("ec2", call.region).get_vpc(vpc).id  # noqa: B018
    except Exception:
        invalid(f"VPC {vpc} cannot be found.")  # words not checked
    groups(call, p.get("securityGroupIds"))
    if alive(call, "in-vpc", vpcId=vpc):
        # words not checked
        conflict(f"VPC {vpc} is already associated with a service network.")
    fields.update(vpcId=vpc, privateDnsEnabled=bool(p.get("privateDnsEnabled")), dnsOptions=deepcopy(options(p)))
    if p.get("securityGroupIds"):
        fields["securityGroupIds"] = p["securityGroupIds"]
    return new(call, "in-vpc", fields)


def options(p):
    given = p.get("dnsOptions") or {}
    # from the documentation: only the verified domains, if private names are on
    return {"privateDnsPreference": "VERIFIED_DOMAINS_ONLY", **given} if p.get("privateDnsEnabled") else given


def groups(call, ids):
    known = {g for vpc in backend("ec2", call.region).groups.values() for g in vpc}
    for g in ids or []:
        if g not in known:
            invalid(f"SecurityGroup {g} cannot be found.")  # words not checked


@instead(SERVICE, "GetServiceNetworkServiceAssociation")
def get_joined_service(call):
    return show(find(call, "in-service"))


@instead(SERVICE, "GetServiceNetworkVpcAssociation")
def get_joined_vpc(call):
    return show(find(call, "in-vpc"))


@instead(SERVICE, "DeleteServiceNetworkServiceAssociation")
def leave_service(call):
    return remove(call, "in-service")


@instead(SERVICE, "DeleteServiceNetworkVpcAssociation")
def leave_vpc(call):
    return remove(call, "in-vpc")


# --- from here on everything is from the documentation ----------------------------------------------------------------


@instead(SERVICE, "UpdateServiceNetworkVpcAssociation")
def update_joined_vpc(call):
    x = find(call, "in-vpc")
    groups(call, call.params.get("securityGroupIds"))
    return update(x, call, "securityGroupIds", "privateDnsEnabled", "dnsOptions", busy=True)


@instead(SERVICE, "UpdateServiceNetwork")
def update_network(call):
    return update(find(call, "network"), call, "authType")


@instead(SERVICE, "UpdateService")
def update_service(call):
    certificate(call)
    names = ("certificateArn", "authType", "idleTimeoutSeconds", "maxRequestDurationSeconds")
    return update(find(call, "service"), call, *names)


@instead(SERVICE, "ListServiceNetworks")
def list_networks(call):
    return listed(call, [network(call, x) for x in alive(call, "network")])


@instead(SERVICE, "ListServices")
def list_services(call):
    return listed(call, [show(x) for x in alive(call, "service")])


def wanted(call, *kinds):
    """What a list is asked for: {field of the thing: ID}."""
    p, out = call.params, {}
    for kind in kinds:
        word = KINDS[kind][0]
        if p.get(word + "Identifier"):
            out[word + "Id"] = short(p[word + "Identifier"])
    return out


@instead(SERVICE, "ListServiceNetworkServiceAssociations")
def list_joined_services(call):
    want = wanted(call, "network", "service")
    if not want:
        invalid("Either serviceNetworkIdentifier or serviceIdentifier must be specified.")  # words not checked
    return listed(call, [show(x) for x in things(call, "in-service").values() if want.items() <= x.items()])


@instead(SERVICE, "ListServiceNetworkVpcAssociations")
def list_joined_vpcs(call):
    want = wanted(call, "network")
    if call.params.get("vpcIdentifier"):
        want["vpcId"] = call.params["vpcIdentifier"]
    if not want:
        invalid("Either serviceNetworkIdentifier or vpcIdentifier must be specified.")  # words not checked
    found = [x for x in things(call, "in-vpc").values() if all(x.get(k) == v for k, v in want.items())]
    return listed(call, [show(x) for x in found])


# --- who may ask a service, and who may use it from another account


def policy(call):
    text = call.params["policy"]
    try:
        assert json.loads(text)["Statement"]
    except Exception:
        invalid("The policy is not valid.")  # words not checked
    return text


def guarded(call):
    """The service or service network of an auth policy."""
    name = short(call.params["resourceIdentifier"])
    return find(call, "network" if name.startswith("sn-") else "service", name)


def state(x):
    return "Active" if x["authType"] == "AWS_IAM" else "Inactive"


@instead(SERVICE, "PutAuthPolicy")
def put_auth(call):
    x, all_ = guarded(call), shelf(call, "auth")
    all_[x["id"]] = {"policy": policy(call), "createdAt": x["createdAt"], "lastUpdatedAt": now()}
    return {**all_[x["id"]], "state": state(x)}


@instead(SERVICE, "GetAuthPolicy")
def get_auth(call):
    x = guarded(call)
    kept = shelf(call, "auth").get(x["id"])
    if kept is None:
        raise Refuse("ResourceNotFoundException", f"Auth policy for {x['id']} cannot be found.")  # words not checked
    return {**kept, "state": state(x)}


@instead(SERVICE, "DeleteAuthPolicy")
def delete_auth(call):
    if shelf(call, "auth").pop(guarded(call)["id"], None) is None:
        raise Refuse("ResourceNotFoundException", "Auth policy cannot be found.")  # words not checked
    return {}


def by_arn(call, resource):
    """The thing with this ARN, of any kind."""
    for kind in KINDS:
        for x in things(call, kind).values():
            if x["arn"] == resource and not x.get("_deleted"):
                return x
    raise Refuse("ResourceNotFoundException", f"Resource {resource} cannot be found.")  # words not checked


@instead(SERVICE, "PutResourcePolicy")
def put_policy(call):
    x = by_arn(call, call.params["resourceArn"])
    shelf(call, "policy")[x["arn"]] = policy(call)
    return {}


@instead(SERVICE, "GetResourcePolicy")
def get_policy(call):
    text = shelf(call, "policy").get(call.params["resourceArn"])
    if text is None:
        raise Refuse("ResourceNotFoundException", "Resource policy cannot be found.")  # words not checked
    return {"policy": text}


@instead(SERVICE, "DeleteResourcePolicy")
def delete_policy(call):
    if shelf(call, "policy").pop(call.params["resourceArn"], None) is None:
        raise Refuse("ResourceNotFoundException", "Resource policy cannot be found.")  # words not checked
    return {}


# --- logs


def destination(call):
    """The place for the logs must exist. A log group is shown with :* at its end."""
    a = call.params["destinationArn"]
    kind, name = a.split(":")[2], a.split(":", 5)[-1]
    if kind == "s3":
        there = name.split("/")[0] in backend("s3").buckets
    elif kind == "logs":
        name = name.removeprefix("log-group:").removesuffix(":*")
        there, a = name in backend("logs", call.region).groups, a.removesuffix(":*") + ":*"
    elif kind == "firehose":
        there = short(name) in backend("firehose", call.region).delivery_streams
    else:
        there = False
    if not there:
        invalid(f"Destination {call.params['destinationArn']} cannot be found.")  # words not checked
    return a


@instead(SERVICE, "CreateAccessLogSubscription")
def create_logs(call):
    p = call.params
    name = short(p["resourceIdentifier"])
    kind = {"sn": "network", "rcfg": "resource"}.get(name.split("-")[0], "service")
    x, place = find(call, kind, name), destination(call)
    type_ = {"serviceNetworkLogType": p.get("serviceNetworkLogType") or "SERVICE"} if kind == "network" else {}
    for other in alive(call, "logs", resourceId=x["id"], **type_):
        if other["destinationArn"].split(":")[2] == place.split(":")[2]:
            # words not checked
            conflict(f"{x['id']} already has an access log subscription with a destination of this type.")
    if place.startswith("arn:aws:s3:::"):
        open_bucket(call, place.split(":")[-1].split("/")[0])
    out = new(call, "logs", {"resourceId": x["id"], "resourceArn": x["arn"], "destinationArn": place, **type_})
    return {**out, "destinationArn": p["destinationArn"]}  # here without the :* of a log group


@instead(SERVICE, "GetAccessLogSubscription")
def get_logs(call):
    return show(find(call, "logs"))


@instead(SERVICE, "UpdateAccessLogSubscription")
def update_logs(call):
    x = find(call, "logs")
    x["destinationArn"] = destination(call)
    return update(x, call)


@instead(SERVICE, "DeleteAccessLogSubscription")
def delete_logs(call):
    return remove(call, "logs")


@instead(SERVICE, "ListAccessLogSubscriptions")
def list_logs(call):
    return listed(call, [show(x) for x in alive(call, "logs", resourceId=short(call.params["resourceIdentifier"]))])


# --- resources in other networks: a gateway in a VPC, and what is behind it


@instead(SERVICE, "CreateResourceGateway")
def create_gateway(call):
    p, ec2 = call.params, backend("ec2", call.region)
    groups(call, p.get("securityGroupIds"))
    vpc = p.get("vpcIdentifier")
    for s in p.get("subnetIds") or []:
        try:
            subnet = ec2.get_subnet(s)
        except Exception:
            invalid(f"Subnet {s} cannot be found.")  # words not checked
        vpc = vpc or subnet.vpc_id
        if subnet.vpc_id != vpc:
            invalid(f"Subnet {s} is not in VPC {vpc}.")  # words not checked
    own = [g.id for g in ec2.groups.get(vpc, {}).values() if g.name == "default"]
    type_ = p.get("ipAddressType") or "IPV4"
    fields = {
        "vpcId": vpc,
        "vpcIdentifier": vpc,
        "subnetIds": p.get("subnetIds") or [],
        "securityGroupIds": p.get("securityGroupIds") or own,
        "ipAddressType": type_,
        "resourceConfigDnsResolution": p.get("resourceConfigDnsResolution") or "PUBLIC",
        "serviceManaged": False,
    }
    if type_ != "IPV6":
        fields["ipv4AddressesPerEni"] = p.get("ipv4AddressesPerEni") or 16
    return new(call, "gateway", fields)


@instead(SERVICE, "GetResourceGateway")
def get_gateway(call):
    return show(find(call, "gateway"))


@instead(SERVICE, "UpdateResourceGateway")
def update_gateway(call):
    x = find(call, "gateway")
    groups(call, call.params.get("securityGroupIds"))
    return update(x, call, "securityGroupIds", "resourceConfigDnsResolution", busy=True)


@instead(SERVICE, "DeleteResourceGateway")
def delete_gateway(call):
    x = find(call, "gateway")
    if any(r.get("resourceGatewayId") == x["id"] for r in things(call, "resource").values()):
        conflict(f"ResourceGateway {x['id']} still has resource configurations.")  # words not checked
    return remove(call, "gateway", x)


@instead(SERVICE, "ListResourceGateways")
def list_gateways(call):
    return listed(call, [show(x) for x in alive(call, "gateway")])


def definition(call, d):
    d = deepcopy(d)
    if d and not re.match(r"arn:aws[\w-]*:", (d.get("arnResource") or {}).get("arn", "arn:aws:")):
        invalid("The ARN of the resource is not valid.")  # words not checked
    return d


@instead(SERVICE, "CreateResourceConfiguration")
def create_resource(call):
    p, type_ = call.params, call.params["type"]
    fields = {
        "type": type_,
        **pick(p, "customDomainName", "groupDomain", "portRanges", "protocol"),
    }
    if type_ != "CHILD":
        share = p.get("allowAssociationToShareableServiceNetwork")
        fields["allowAssociationToShareableServiceNetwork"] = True if share is None else share
    if type_ == "GROUP":
        fields.setdefault("portRanges", ["1-65535"])
    else:
        fields["amazonManaged"] = False
    if type_ == "CHILD":
        parent = find(call, "resource", p.get("resourceConfigurationGroupIdentifier") or "none")
        if parent["type"] != "GROUP":
            invalid(f"ResourceConfiguration {parent['id']} is not a group.")  # words not checked
        fields.update(pick(parent, "resourceGatewayId", "protocol"), resourceConfigurationGroupId=parent["id"])
    else:
        if type_ != "ARN" or p.get("resourceGatewayIdentifier"):
            fields["resourceGatewayId"] = find(call, "gateway", p.get("resourceGatewayIdentifier") or "none")["id"]
        if type_ in ("SINGLE", "GROUP"):
            fields.setdefault("protocol", "TCP")
    if type_ != "GROUP":
        if not p.get("resourceConfigurationDefinition"):
            # words not checked
            invalid(f"A resource configuration of type {type_} needs a resource configuration definition.")
        fields["resourceConfigurationDefinition"] = definition(call, p["resourceConfigurationDefinition"])
    if p.get("domainVerificationIdentifier"):
        d = find(call, "domain")
        fields.update(domainVerificationId=d["id"], domainVerificationArn=d["arn"])
    out = new(call, "resource", fields)
    del out["createdAt"]
    return out


@instead(SERVICE, "GetResourceConfiguration")
def get_resource(call):
    x = find(call, "resource")
    d = shelf(call, "domain").get(x.get("domainVerificationId"))
    return {**show(x), **({"domainVerificationStatus": d["status"]} if d else {})}


@instead(SERVICE, "UpdateResourceConfiguration")
def update_resource(call):
    x = find(call, "resource")
    if call.params.get("resourceConfigurationDefinition"):
        x["resourceConfigurationDefinition"] = definition(call, call.params["resourceConfigurationDefinition"])
    return update(x, call, "allowAssociationToShareableServiceNetwork", "portRanges")


@instead(SERVICE, "DeleteResourceConfiguration")
def delete_resource(call):
    x = find(call, "resource")
    if any(a["resourceConfigurationId"] == x["id"] for a in things(call, "in-resource").values()):
        conflict(f"ResourceConfiguration {x['id']} still has associations.")  # words not checked
    if any(r.get("resourceConfigurationGroupId") == x["id"] for r in things(call, "resource").values()):
        conflict(f"ResourceConfiguration {x['id']} still has child configurations.")  # words not checked
    for logs in alive(call, "logs", resourceId=x["id"]):
        remove(call, "logs", logs)
    remove(call, "resource", x)
    return {}


@instead(SERVICE, "ListResourceConfigurations")
def list_resources(call):
    want = {}
    if call.params.get("resourceConfigurationGroupIdentifier"):
        want["resourceConfigurationGroupId"] = short(call.params["resourceConfigurationGroupIdentifier"])
    want.update(wanted(call, "gateway", "domain"))
    return listed(call, [show(x) for x in alive(call, "resource", **want)])


@instead(SERVICE, "CreateServiceNetworkResourceAssociation")
def join_resource(call):
    r = find(call, "resource")
    net, fields = of_network(call)
    if alive(call, "in-resource", serviceNetworkId=net["id"], resourceConfigurationId=r["id"]):
        # words not checked
        conflict(f"ResourceConfiguration {r['id']} is already associated with ServiceNetwork {net['id']}.")
    fields.update(
        resourceConfigurationId=r["id"],
        resourceConfigurationArn=r["arn"],
        resourceConfigurationName=r["name"],
        privateDnsEnabled=bool(call.params.get("privateDnsEnabled")),
        isManagedAssociation=False,
    )
    out = new(call, "in-resource", fields)
    x = shelf(call, "in-resource")[out["id"]]
    name = f"{x['id']}.{r['id']}.4232ccc.vpc-lattice-rsc.{call.region}.on.aws"
    x["dnsEntry"] = {"domainName": name, "hostedZoneId": zone(call.region, "resources")}
    if fields["privateDnsEnabled"] and r.get("customDomainName"):
        x["privateDnsEntry"] = {"domainName": r["customDomainName"], "hostedZoneId": zone(call.region, "resources")}
    return show(x)


@instead(SERVICE, "GetServiceNetworkResourceAssociation")
def get_joined_resource(call):
    return show(find(call, "in-resource"))


@instead(SERVICE, "DeleteServiceNetworkResourceAssociation")
def leave_resource(call):
    return remove(call, "in-resource")


@instead(SERVICE, "ListServiceNetworkResourceAssociations")
def list_joined_resources(call):
    want = wanted(call, "network", "resource")
    return listed(call, [show(x) for x in alive(call, "in-resource", **want)])


# --- endpoints of EC2 that lead to a service network or a resource: they belong to EC2, here they are only shown


def endpoints(call, field, wish):
    found = []
    for e in backend("ec2", call.region).vpc_end_points.values():
        a = getattr(e, field, None)
        if a and short(a) == short(wish):
            found.append({"vpcEndpointId": e.id, "vpcId": e.vpc_id, "state": getattr(e, "state", "available"), "to": a})
    return found


@instead(SERVICE, "ListServiceNetworkVpcEndpointAssociations")
def list_network_endpoints(call):
    x = find(call, "network")
    found = endpoints(call, "service_network_arn", x["id"])
    more = {"vpcEndpointOwnerId": ACCOUNT, "serviceNetworkArn": x["arn"], "createdAt": x["createdAt"]}
    return listed(call, [{**e, **more, "id": e["vpcEndpointId"].replace("vpce-", "snvpcea-")} for e in found])


def resource_endpoints(call, x):
    out = []
    for e in endpoints(call, "resource_configuration_arn", x["id"]):
        id_ = e["vpcEndpointId"].replace("vpce-", "rea-")
        out.append(
            {
                "id": id_,
                "arn": arn(call, "resourceendpointassociation/" + id_),
                "resourceConfigurationId": x["id"],
                "resourceConfigurationArn": x["arn"],
                "resourceConfigurationName": x["name"],
                "vpcEndpointId": e["vpcEndpointId"],
                "vpcEndpointOwner": ACCOUNT,
                "createdBy": ACCOUNT,
                "createdAt": x["createdAt"],
            }
        )
    return out


@instead(SERVICE, "ListResourceEndpointAssociations")
def list_resource_endpoints(call):
    p, out = call.params, resource_endpoints(call, find(call, "resource"))
    out = [e for e in out if p.get("vpcEndpointId") in (None, e["vpcEndpointId"])]
    return listed(call, out)


@instead(SERVICE, "DeleteResourceEndpointAssociation")
def delete_resource_endpoint(call):
    name = short(call.params["resourceEndpointAssociationIdentifier"])
    for x in alive(call, "resource"):
        for e in resource_endpoints(call, x):
            if e["id"] == name:
                return e
    raise Refuse("ResourceNotFoundException", f"Association {name} cannot be found.")


# --- proof that a domain is yours


@instead(SERVICE, "StartDomainVerification")
def start_domain(call):
    name = call.params["domainName"]
    if alive(call, "domain", domainName=name):
        conflict(f"DomainVerification for {name} already exists.")  # words not checked
    proof = {"name": f"_{secrets.token_hex(10)}", "value": f"vpc-lattice:{secrets.token_hex(10)}"}
    return new(call, "domain", {"domainName": name, "status": "PENDING", "txtMethodConfig": proof})


@instead(SERVICE, "GetDomainVerification")
def get_domain(call):
    return show(find(call, "domain"))


@instead(SERVICE, "DeleteDomainVerification")
def delete_domain(call):
    x = find(call, "domain")
    if alive(call, "resource", domainVerificationId=x["id"]):
        conflict(f"DomainVerification {x['id']} is in use by a resource configuration.")  # words not checked
    return remove(call, "domain", x)


@instead(SERVICE, "ListDomainVerifications")
def list_domains(call):
    return listed(call, [show(x) for x in alive(call, "domain")])


# --- tags -------------------------------------------------------------------------------------------------------------


@instead(SERVICE, "ListTagsForResource")
def list_tags(call):
    return {"tags": by_arn(call, call.params["resourceArn"])["tags"]}


def quiet(call):
    """AWS answers 204 here, though its API model says 200."""
    write = call.written
    call.written = lambda result: write(result, 204)
    return {}


@instead(SERVICE, "TagResource")
def tag(call):
    by_arn(call, call.params["resourceArn"])["tags"].update(call.params["tags"])
    return quiet(call)


# from the documentation
@instead(SERVICE, "UntagResource")
def untag(call):
    tags = by_arn(call, call.params["resourceArn"])["tags"]
    for name, value in parse_qsl(call.path.partition("?")[2], keep_blank_values=True):
        if name == "tagKeys":
            tags.pop(value, None)
    return quiet(call)


# --- what EC2 shows of it ---------------------------------------------------------------------------------------------

WAYS = (
    {"DestinationCidrBlock": "169.254.171.0/24"},
    {"DestinationCidrBlock": "129.224.0.0/17"},
    {"DestinationIpv6CidrBlock": "fd00:ec2:80::/64"},
)


def here(call, kind):
    return [x for x in SHELVES[SERVICE, call.region, kind].values() if not x.get("_deleted")]


@after("ec2", "DescribeRouteTables")
def ways(call):
    """Every route table of a VPC that belongs to a service network has ways to it."""
    inside = {x["vpcId"] for x in here(call, "in-vpc") if since(x["_since"]) > TAKES}
    for table in call.answer.get("RouteTables") or []:
        if table.get("VpcId") in inside:
            more = [{**w, "GatewayId": "VpcLattice", "Origin": "CreateRoute", "State": "active"} for w in WAYS]
            table["Routes"] = [*table.get("Routes", []), *more]


@after("ec2", "DescribeSubnets")
def taken(call):
    """A resource gateway takes a block of addresses in each of its subnets."""
    for subnet in call.answer.get("Subnets") or []:
        for x in here(call, "gateway"):
            if subnet["SubnetId"] in x["subnetIds"]:
                subnet["AvailableIpAddressCount"] -= x.get("ipv4AddressesPerEni", 0)
