"""Global Accelerator: two fixed addresses for the whole world, their listeners, and the groups of endpoints behind them.

moto does not have it. Compared with recordings of real AWS, except where a line says "from the documentation".
The service has no region: everything is on one shelf, whatever region the program names.
"""

import ipaddress
import itertools
import random
import secrets

from ..layer import ACCOUNT, Refuse, backend, instead, now
from ..shelves import SHELVES, by_key, deepcopy, page, pick, short_id, since, tagged, uid, untagged

SERVICE = "globalaccelerator"
TAKES = 1  # seconds until a change has arrived everywhere. On AWS up to a few minutes
WORDS = {  # kind: (its name in the API, the error when it is missing, its name in messages)
    "accelerator": ("Accelerator", "AcceleratorNotFoundException", "accelerator"),
    "listener": ("Listener", "ListenerNotFoundException", "listener"),
    "group": ("EndpointGroup", "EndpointGroupNotFoundException", "endpoint group"),
    "attachment": ("Attachment", "AttachmentNotFoundException", "attachment"),
}


def things(kind):
    return SHELVES[SERVICE, "", kind]


def find(kind, arn, custom=None):
    """custom: only a thing for custom routing (True), or only another one (False)."""
    x = things(kind).get(arn)
    if x is None or custom is not None and x.get("_custom", False) != custom:
        _, error, said = WORDS[kind]
        raise Refuse(error, f"The {said} {arn} does not exist.")  # words not checked
    return x


def shown(x):
    return deepcopy({k: v for k, v in x.items() if k[0] != "_"})


def invalid(text):
    raise Refuse("InvalidArgumentException", text)


# --- accelerators -----------------------------------------------------------------------------------------------------


def addresses(given=()):
    """Two addresses, each from another part of the network of AWS."""
    made = [f"{a}.{b}.{random.randint(1, 254)}.{random.randint(1, 254)}" for a, b in ((75, 2), (3, 33))]
    return list(given) + made[len(given) :]


def six():
    start = "2600:9000:" + ":".join(f"{secrets.randbelow(65536):x}" for _ in range(2))
    return [f"{start}:{n}:{secrets.randbelow(65536):x}:{secrets.randbelow(65536):x}:1" for n in ("a1", "a2")]


def families(x, type_, given=()):
    """The addresses and names that belong to this type of address."""
    old = {s["IpAddressFamily"]: s for s in x.get("IpSets", [])}
    four = old.get("IPv4") or {"IpFamily": "IPv4", "IpAddresses": addresses(given), "IpAddressFamily": "IPv4"}
    if given:
        four["IpAddresses"] = addresses(given)
    x["IpAddressType"], x["IpSets"] = type_, [four]
    x.pop("DualStackDnsName", None)
    if type_ == "DUAL_STACK":  # from the documentation
        x["IpSets"].append(old.get("IPv6") or {"IpFamily": "IPv6", "IpAddresses": six(), "IpAddressFamily": "IPv6"})
        x["DualStackDnsName"] = x["DnsName"].replace(".awsglobal", ".dualstack.awsglobal")


def accelerator(x):
    out = shown(x)
    for s in out["IpSets"]:
        s["IpAddressDetails"] = [{"IpAddress": a, "NetworkZone": f"nz{n}"} for n, a in enumerate(s["IpAddresses"], 1)]
    return {**out, "Status": "IN_PROGRESS" if since(x["_since"]) < TAKES else "DEPLOYED"}


def touched(x):
    """Every change has to reach the whole world again."""
    x["_since"] = now()


def create(call, custom):
    p, arn = call.params, f"arn:aws:globalaccelerator::{ACCOUNT}:accelerator/{uid()}"
    if len(p.get("IpAddresses") or []) > 2:
        invalid("You can specify at most two addresses.")  # words not checked
    x = {
        "AcceleratorArn": arn,
        "Name": p["Name"],
        "Enabled": p.get("Enabled", True),
        "DnsName": f"a{short_id(16)}.awsglobalaccelerator.com",
        "CreatedTime": now(),
        "LastModifiedTime": now(),
        "_attributes": {"FlowLogsEnabled": False},
        "_tags": deepcopy(p.get("Tags") or []),
        "_custom": custom,
    }
    families(x, p.get("IpAddressType") or "IPV4", p.get("IpAddresses") or ())
    touched(x)
    things("accelerator")[arn] = x
    return {"Accelerator": accelerator(x)}


def update(call, custom):
    p, x = call.params, find("accelerator", call.params["AcceleratorArn"], custom)
    x.update(pick(p, "Name", "Enabled"))
    families(x, p.get("IpAddressType") or x["IpAddressType"], p.get("IpAddresses") or ())
    x["LastModifiedTime"] = now()
    touched(x)
    return {"Accelerator": accelerator(x)}


def delete(call, custom):
    x = find("accelerator", call.params["AcceleratorArn"], custom)
    if any(y["_of"] == x["AcceleratorArn"] for y in things("listener").values()):
        # words not checked
        raise Refuse("AssociatedListenerFoundException", "The accelerator still has listeners. Delete them first.")
    if x["Enabled"]:
        # words not checked
        raise Refuse("AcceleratorNotDisabledException", "The accelerator must be disabled before it can be deleted.")
    del things("accelerator")[x["AcceleratorArn"]]
    return {}


def attributes(call, custom):
    p, x = call.params, find("accelerator", call.params["AcceleratorArn"], custom)
    if call.operation.startswith("Update"):  # from the documentation
        wish = {**x["_attributes"], **pick(p, "FlowLogsEnabled", "FlowLogsS3Bucket", "FlowLogsS3Prefix")}
        if wish["FlowLogsEnabled"]:
            if not wish.get("FlowLogsS3Bucket") or not wish.get("FlowLogsS3Prefix"):
                invalid("Flow logs need a bucket and a prefix.")  # words not checked
            if wish["FlowLogsS3Bucket"] not in backend("s3").buckets:
                invalid(f"The bucket {wish['FlowLogsS3Bucket']} does not exist.")  # words not checked
        x["_attributes"] = wish
        touched(x)
    return {"AcceleratorAttributes": x["_attributes"]}


def listed(call, name, items):
    items, more = page(call, items, "MaxResults")
    return {name: items, **more}


def accelerators(call, custom):
    return listed(
        call, "Accelerators", [accelerator(x) for x in things("accelerator").values() if x["_custom"] is custom]
    )


@instead(SERVICE, "CreateAccelerator")
def create_accelerator(call):
    return create(call, False)


@instead(SERVICE, "DescribeAccelerator")
def describe_accelerator(call):
    return {"Accelerator": accelerator(find("accelerator", call.params["AcceleratorArn"], False))}


@instead(SERVICE, "UpdateAccelerator")
def update_accelerator(call):
    return update(call, False)


@instead(SERVICE, "DeleteAccelerator")
def delete_accelerator(call):
    return delete(call, False)


@instead(SERVICE, "DescribeAcceleratorAttributes", "UpdateAcceleratorAttributes")
def accelerator_attributes(call):
    return attributes(call, False)


# from the documentation
@instead(SERVICE, "ListAccelerators")
def list_accelerators(call):
    return accelerators(call, False)


# --- listeners --------------------------------------------------------------------------------------------------------


def free_ports(ranges, owner, protocol=None, but=None):
    for r in ranges:
        if r["FromPort"] > r["ToPort"]:
            raise Refuse("InvalidPortRangeException", "The first port is higher than the last.")  # words not checked
    for x in things("listener").values():
        if x["_of"] != owner or x["ListenerArn"] == but or x.get("Protocol") != protocol:
            continue
        if any(a["FromPort"] <= b["ToPort"] and b["FromPort"] <= a["ToPort"] for a in ranges for b in x["PortRanges"]):
            # words not checked
            raise Refuse("InvalidPortRangeException", "The port range overlaps with the one of another listener.")


def new_listener(call, custom, **more):
    p = call.params
    owner = find("accelerator", p["AcceleratorArn"], custom)
    free_ports(p["PortRanges"], owner["AcceleratorArn"], more.get("Protocol"))
    arn = f"{owner['AcceleratorArn']}/listener/{short_id(8)}"
    x = {"ListenerArn": arn, "PortRanges": deepcopy(p["PortRanges"]), **more}
    things("listener")[arn] = {**x, "_of": owner["AcceleratorArn"], "_custom": custom, "_tags": []}
    touched(owner)
    return {"Listener": x}


def change_listener(call, custom, *names):
    p = call.params
    x = find("listener", p["ListenerArn"], custom)
    free_ports(p.get("PortRanges") or [], x["_of"], p.get("Protocol") or x.get("Protocol"), x["ListenerArn"])
    x.update(pick(p, "PortRanges", *names))
    touched(find("accelerator", x["_of"]))
    return {"Listener": shown(x)}


def delete_listener(call, custom):
    x = find("listener", call.params["ListenerArn"], custom)
    if any(g["_of"] == x["ListenerArn"] for g in things("group").values()):
        # words not checked
        raise Refuse("AssociatedEndpointGroupFoundException", "The listener still has an endpoint group.")
    touched(find("accelerator", x["_of"]))
    del things("listener")[x["ListenerArn"]]
    return {}


def listeners(call, custom):
    owner = find("accelerator", call.params["AcceleratorArn"], custom)["AcceleratorArn"]
    return listed(call, "Listeners", [shown(x) for x in things("listener").values() if x["_of"] == owner])


@instead(SERVICE, "CreateListener")
def create_normal_listener(call):
    p = call.params
    return new_listener(call, False, Protocol=p["Protocol"], ClientAffinity=p.get("ClientAffinity") or "NONE")


@instead(SERVICE, "DescribeListener")
def describe_listener(call):
    return {"Listener": shown(find("listener", call.params["ListenerArn"], False))}


# from the documentation
@instead(SERVICE, "UpdateListener")
def update_listener(call):
    return change_listener(call, False, "Protocol", "ClientAffinity")


@instead(SERVICE, "DeleteListener")
def delete_normal_listener(call):
    return delete_listener(call, False)


# from the documentation
@instead(SERVICE, "ListListeners")
def list_listeners(call):
    return listeners(call, False)


# --- groups of endpoints ----------------------------------------------------------------------------------------------


def kind_of(endpoint, region, shared=False):
    """What an endpoint is: address, instance, application, network or subnet. It must exist in the region of its group."""
    try:
        if endpoint.startswith("eipalloc-"):
            backend("ec2", region).describe_addresses([endpoint])
            return "address"
        if endpoint.startswith("i-"):
            backend("ec2", region).get_instance(endpoint)
            return "instance"
        if endpoint.startswith("subnet-"):
            return "subnet" if backend("ec2", region).get_subnet(endpoint) else None
        return backend("elbv2", region).load_balancers[endpoint].loadbalancer_type or "application"
    except Exception:
        if shared:  # it belongs to another account
            return "other"
        invalid(f"The endpoint {endpoint} does not exist in {region}.")  # words not checked


def answers(id_, kind, region):
    """An address that belongs to no server is not healthy. All others are, after a moment."""
    if kind != "address":
        return True
    found = backend("ec2", region).describe_addresses([id_])
    return bool(found and (found[0].instance or found[0].eni))


def endpoint(c, region):
    if c.get("AttachmentArn"):
        find("attachment", c["AttachmentArn"])
    kind = kind_of(c["EndpointId"], region, bool(c.get("AttachmentArn")))
    keeps = c.get("ClientIPPreservationEnabled")
    return {
        "EndpointId": c["EndpointId"],
        "Weight": 128 if c.get("Weight") is None else c["Weight"],
        "ClientIPPreservationEnabled": keeps if keeps is not None else kind in ("application", "instance"),
        "HealthState": "HEALTHY" if answers(c["EndpointId"], kind, region) else "UNHEALTHY",
        "_since": now(),
    }


def group(x):
    out = shown(x)
    for e in out.get("EndpointDescriptions", []):
        if "_since" in e and since(e.pop("_since")) < TAKES and e["HealthState"] == "HEALTHY":
            e["HealthState"] = "INITIAL"  # from the documentation
    return out


def group_of(call):
    return find("group", call.params["EndpointGroupArn"], "Custom" in call.operation)


def group_changed(x):
    touched(find("accelerator", find("listener", x["_of"])["_of"]))


def new_group(call, custom, **fields):
    p = call.params
    owner, region = find("listener", p["ListenerArn"], custom), p["EndpointGroupRegion"]
    if any(g["_of"] == owner["ListenerArn"] and g["EndpointGroupRegion"] == region for g in things("group").values()):
        raise Refuse(
            "EndpointGroupAlreadyExistsException",
            f"The listener already has an endpoint group in {region}.",  # words not checked
        )
    arn = f"{owner['ListenerArn']}/endpoint-group/{secrets.token_hex(6)}"
    x = {"EndpointGroupArn": arn, "EndpointGroupRegion": region, **fields}
    x.update(_of=owner["ListenerArn"], _custom=custom, _tags=[], _allowed={})
    things("group")[arn] = x
    group_changed(x)
    return {"EndpointGroup": group(x)}


HEALTH = ("TrafficDialPercentage", "HealthCheckPort", "HealthCheckProtocol", "HealthCheckPath")
HEALTH += ("HealthCheckIntervalSeconds", "ThresholdCount", "PortOverrides")


@instead(SERVICE, "CreateEndpointGroup")
def create_group(call):
    p = call.params
    ports = find("listener", p["ListenerArn"], False)["PortRanges"]
    fields = {
        "EndpointDescriptions": [endpoint(c, p["EndpointGroupRegion"]) for c in p.get("EndpointConfigurations") or []],
        "TrafficDialPercentage": 100.0,
        "HealthCheckPort": ports[0]["FromPort"],
        "HealthCheckProtocol": "TCP",
        "HealthCheckIntervalSeconds": 30,
        "ThresholdCount": 3,
        **pick(p, *HEALTH),
    }
    if fields["HealthCheckProtocol"] != "TCP":
        fields.setdefault("HealthCheckPath", "/")
    return new_group(call, False, **fields)


@instead(SERVICE, "DescribeEndpointGroup", "DescribeCustomRoutingEndpointGroup")
def describe_group(call):
    return {"EndpointGroup": group(group_of(call))}


# from the documentation
@instead(SERVICE, "UpdateEndpointGroup")
def update_group(call):
    p, x = call.params, group_of(call)
    x.update(pick(p, *HEALTH))
    if p.get("EndpointConfigurations") is not None:  # the whole new list
        x["EndpointDescriptions"] = [endpoint(c, x["EndpointGroupRegion"]) for c in p["EndpointConfigurations"]]
    if x["HealthCheckProtocol"] != "TCP":
        x.setdefault("HealthCheckPath", "/")
    group_changed(x)
    return {"EndpointGroup": group(x)}


@instead(SERVICE, "DeleteEndpointGroup", "DeleteCustomRoutingEndpointGroup")
def delete_group(call):
    del things("group")[group_of(call)["EndpointGroupArn"]]  # the accelerator stays DEPLOYED
    return {}


# from the documentation
@instead(SERVICE, "ListEndpointGroups", "ListCustomRoutingEndpointGroups")
def list_groups(call):
    owner = find("listener", call.params["ListenerArn"], "Custom" in call.operation)["ListenerArn"]
    return listed(call, "EndpointGroups", [group(x) for x in things("group").values() if x["_of"] == owner])


# from the documentation
@instead(SERVICE, "AddEndpoints")
def add_endpoints(call):
    x = group_of(call)
    new = [endpoint(c, x["EndpointGroupRegion"]) for c in call.params["EndpointConfigurations"]]
    ids = {e["EndpointId"] for e in new}
    x["EndpointDescriptions"] = [e for e in x["EndpointDescriptions"] if e["EndpointId"] not in ids] + new
    group_changed(x)
    added = [e for e in group(x)["EndpointDescriptions"] if e["EndpointId"] in ids]
    return {"EndpointDescriptions": added, "EndpointGroupArn": x["EndpointGroupArn"]}


# from the documentation
@instead(SERVICE, "RemoveEndpoints")
def remove_endpoints(call):
    x = group_of(call)
    ids = {e["EndpointId"] for e in call.params["EndpointIdentifiers"]}
    x["EndpointDescriptions"] = [e for e in x["EndpointDescriptions"] if e["EndpointId"] not in ids]
    group_changed(x)
    return {}


# --- tags -------------------------------------------------------------------------------------------------------------


def by_arn(call):
    arn = call.params["ResourceArn"]
    kind = next((k for k, w in (("group", "/endpoint-group/"), ("listener", "/listener/")) if w in arn), "accelerator")
    return find("attachment" if ":attachment/" in arn else kind, arn)


@instead(SERVICE, "ListTagsForResource")
def list_tags(call):
    return {"Tags": by_key(by_arn(call)["_tags"])}


# from the documentation
@instead(SERVICE, "TagResource")
def tag(call):
    x = by_arn(call)
    x["_tags"] = tagged(x["_tags"], call.params["Tags"])
    return {}


# from the documentation
@instead(SERVICE, "UntagResource")
def untag(call):
    x = by_arn(call)
    x["_tags"] = untagged(x["_tags"], call.params["TagKeys"])
    return {}


# --- custom routing, where every port leads to one address in a subnet: all from the documentation --------------------


@instead(SERVICE, "CreateCustomRoutingAccelerator")
def create_custom(call):
    return create(call, True)


@instead(SERVICE, "DescribeCustomRoutingAccelerator")
def describe_custom(call):
    return {"Accelerator": accelerator(find("accelerator", call.params["AcceleratorArn"], True))}


@instead(SERVICE, "UpdateCustomRoutingAccelerator")
def update_custom(call):
    return update(call, True)


@instead(SERVICE, "DeleteCustomRoutingAccelerator")
def delete_custom(call):
    return delete(call, True)


@instead(SERVICE, "DescribeCustomRoutingAcceleratorAttributes", "UpdateCustomRoutingAcceleratorAttributes")
def custom_attributes(call):
    return attributes(call, True)


@instead(SERVICE, "ListCustomRoutingAccelerators")
def list_custom(call):
    return accelerators(call, True)


@instead(SERVICE, "CreateCustomRoutingListener")
def create_custom_listener(call):
    return new_listener(call, True)


@instead(SERVICE, "DescribeCustomRoutingListener")
def describe_custom_listener(call):
    return {"Listener": shown(find("listener", call.params["ListenerArn"], True))}


@instead(SERVICE, "UpdateCustomRoutingListener")
def update_custom_listener(call):
    return change_listener(call, True)


@instead(SERVICE, "DeleteCustomRoutingListener")
def delete_custom_listener(call):
    return delete_listener(call, True)


@instead(SERVICE, "ListCustomRoutingListeners")
def list_custom_listeners(call):
    return listeners(call, True)


@instead(SERVICE, "CreateCustomRoutingEndpointGroup")
def create_custom_group(call):
    wish = deepcopy(call.params["DestinationConfigurations"])
    return new_group(call, True, DestinationDescriptions=wish, EndpointDescriptions=[])


@instead(SERVICE, "AddCustomRoutingEndpoints")
def add_custom_endpoints(call):
    x, new = group_of(call), []
    for c in call.params["EndpointConfigurations"]:
        id_ = c["EndpointId"]
        if any(e["EndpointId"] == id_ for e in x["EndpointDescriptions"] + new):
            raise Refuse("EndpointAlreadyExistsException", f"The endpoint {id_} already exists.")  # words not checked
        if not id_.startswith("subnet-"):
            invalid("An endpoint for custom routing must be a subnet.")  # words not checked
        kind_of(id_, x["EndpointGroupRegion"], bool(c.get("AttachmentArn")))
        new.append({"EndpointId": id_})
    x["EndpointDescriptions"] += new
    group_changed(x)
    return {"EndpointDescriptions": new, "EndpointGroupArn": x["EndpointGroupArn"]}


@instead(SERVICE, "RemoveCustomRoutingEndpoints")
def remove_custom_endpoints(call):
    x, ids = group_of(call), set(call.params["EndpointIds"])
    if ids - {e["EndpointId"] for e in x["EndpointDescriptions"]}:
        raise Refuse("EndpointNotFoundException", "The endpoint does not exist.")  # words not checked
    x["EndpointDescriptions"] = [e for e in x["EndpointDescriptions"] if e["EndpointId"] not in ids]
    group_changed(x)
    return {}


@instead(SERVICE, "AllowCustomRoutingTraffic", "DenyCustomRoutingTraffic")
def traffic(call):
    """Nothing may come in until it is allowed, for a whole subnet or for single addresses and ports."""
    p, x, yes = call.params, group_of(call), call.operation.startswith("Allow")
    rule = x["_allowed"].setdefault(p["EndpointId"], {"all": False, "some": {}})
    if p.get("AllowAllTrafficToEndpoint") or p.get("DenyAllTrafficToEndpoint"):
        rule.update(all=yes, some={})
    for address in p.get("DestinationAddresses") or []:
        for port in p.get("DestinationPorts") or [None]:
            rule["some"][address, port] = yes
    return {}


def mappings(x_accelerator):
    """Each port of the listeners, one after the other, and the address and port that it leads to."""
    for x in things("listener").values():
        if x["_of"] != x_accelerator["AcceleratorArn"]:
            continue
        ports = itertools.chain.from_iterable(range(r["FromPort"], r["ToPort"] + 1) for r in x["PortRanges"])
        for g in things("group").values():
            if g["_of"] != x["ListenerArn"]:
                continue
            for e in g["EndpointDescriptions"]:
                net = backend("ec2", g["EndpointGroupRegion"]).get_subnet(e["EndpointId"]).cidr_block
                rule = g["_allowed"].get(e["EndpointId"], {"all": False, "some": {}})
                for address in map(str, ipaddress.ip_network(net)):
                    for d in g["DestinationDescriptions"]:
                        for port in range(d["FromPort"], d["ToPort"] + 1):
                            outside = next(ports, None)
                            if outside is None:
                                return
                            single = rule["some"].get((address, port), rule["some"].get((address, None)))
                            yield {
                                "AcceleratorPort": outside,
                                "EndpointGroupArn": g["EndpointGroupArn"],
                                "EndpointGroupRegion": g["EndpointGroupRegion"],
                                "EndpointId": e["EndpointId"],
                                "DestinationSocketAddress": {"IpAddress": address, "Port": port},
                                "Protocols": d["Protocols"],
                                "DestinationTrafficState": "ALLOW"
                                if (rule["all"] if single is None else single)
                                else "DENY",
                            }


@instead(SERVICE, "ListCustomRoutingPortMappings")
def port_mappings(call):
    x, only = find("accelerator", call.params["AcceleratorArn"], True), call.params.get("EndpointGroupArn")
    return listed(call, "PortMappings", [m for m in mappings(x) if only in (None, m["EndpointGroupArn"])])


@instead(SERVICE, "ListCustomRoutingPortMappingsByDestination")
def port_mappings_of(call):
    p, out = call.params, []
    for x in things("accelerator").values():
        for m in mappings(x) if x["_custom"] else ():
            if (m["EndpointId"], m["DestinationSocketAddress"]["IpAddress"]) == (
                p["EndpointId"],
                p["DestinationAddress"],
            ):
                outside = [
                    {"IpAddress": a, "Port": m["AcceleratorPort"]} for s in x["IpSets"] for a in s["IpAddresses"]
                ]
                out.append({**m, **pick(x, "AcceleratorArn", "IpAddressType"), "AcceleratorSocketAddresses": outside})
    return listed(call, "DestinationPortMappings", out)


# --- sharing with other accounts: all from the documentation ----------------------------------------------------------


@instead(SERVICE, "CreateCrossAccountAttachment")
def create_attachment(call):
    p, arn = call.params, f"arn:aws:globalaccelerator::{ACCOUNT}:attachment/{uid()}"
    x = {
        "AttachmentArn": arn,
        "Name": p["Name"],
        "Principals": deepcopy(p.get("Principals") or []),
        "Resources": deepcopy(p.get("Resources") or []),
        "LastModifiedTime": now(),
        "CreatedTime": now(),
        "_tags": deepcopy(p.get("Tags") or []),
    }
    things("attachment")[arn] = x
    return {"CrossAccountAttachment": shown(x)}


@instead(SERVICE, "DescribeCrossAccountAttachment")
def describe_attachment(call):
    return {"CrossAccountAttachment": shown(find("attachment", call.params["AttachmentArn"]))}


@instead(SERVICE, "UpdateCrossAccountAttachment")
def update_attachment(call):
    p, x = call.params, find("attachment", call.params["AttachmentArn"])
    x.update(pick(p, "Name"))
    for field in ("Principals", "Resources"):
        gone, more = p.get("Remove" + field) or [], p.get("Add" + field) or []
        kept = [v for v in x[field] if v not in gone]
        x[field] = kept + [deepcopy(v) for v in more if v not in kept]
    x["LastModifiedTime"] = now()
    return {"CrossAccountAttachment": shown(x)}


@instead(SERVICE, "DeleteCrossAccountAttachment")
def delete_attachment(call):
    del things("attachment")[find("attachment", call.params["AttachmentArn"])["AttachmentArn"]]
    return {}


@instead(SERVICE, "ListCrossAccountAttachments")
def list_attachments(call):
    return listed(call, "CrossAccountAttachments", [shown(x) for x in things("attachment").values()])


@instead(SERVICE, "ListCrossAccountResourceAccounts")
def list_accounts(call):
    """No other account shares something with this one."""
    return {"ResourceOwnerAwsAccountIds": []}


@instead(SERVICE, "ListCrossAccountResources")
def list_shared(call):
    return {"CrossAccountResources": []}


@instead(SERVICE, "ListByoipCidrs")
def list_own_addresses(call):
    """Own address ranges need a proof that they are yours, so the mock has none."""
    return {"ByoipCidrs": []}
