"""Smaller parts of EC2 networks: a copy of traffic, tests of a way, reservations, route servers, Verified Access."""

import ipaddress
import json

from ..layer import ACCOUNT, Refuse, backend, before, instead, now
from ..shelves import arn, deepcopy, ec2_id, page, pick, shelf, since, uid
from ..things import Kind, matches, with_token


def yes(value):
    return str(value or "").lower() == "true"


# --- a copy of traffic ------------------------------------------------------------------------------------------------

MIRRORS = {"wait": 0, "seen": 0, "state": None}
FILTER = Kind(
    "tmf",
    "TrafficMirrorFilterId",
    ("InvalidTrafficMirrorFilterId.NotFound", "The traffic mirror filter ID '{}' does not exist"),
    **MIRRORS,
)
TARGET = Kind(
    "tmt",
    "TrafficMirrorTargetId",
    ("InvalidTrafficMirrorTargetId.NotFound", "The traffic mirror target ID '{}' does not exist"),
    **MIRRORS,
)
SESSION = Kind(
    "tms",
    "TrafficMirrorSessionId",
    ("InvalidTrafficMirrorSessionId.NotFound", "The traffic mirror session ID '{}' does not exist"),
    **MIRRORS,
)


@instead("ec2", "CreateTrafficMirrorFilter")
def create_filter(call):
    empty = {"IngressFilterRules": [], "EgressFilterRules": [], "NetworkServices": []}
    x = FILTER.make(call, "traffic-mirror-filter", Description=call.params.get("Description"), **empty)
    return with_token(call, {"TrafficMirrorFilter": FILTER.view(x)})


@instead("ec2", "DescribeTrafficMirrorFilters")
def describe_filters(call):
    return FILTER.answer(call, "TrafficMirrorFilters", call.params.get("TrafficMirrorFilterIds"))


@instead("ec2", "ModifyTrafficMirrorFilterNetworkServices")
def filter_services(call):
    x, p = FILTER.get(call, call.params["TrafficMirrorFilterId"]), call.params
    have = [s for s in x["data"]["NetworkServices"] if s not in (p.get("RemoveNetworkServices") or [])]
    x["data"]["NetworkServices"] = have + [s for s in p.get("AddNetworkServices") or [] if s not in have]
    return {"TrafficMirrorFilter": FILTER.view(x)}


@instead("ec2", "DeleteTrafficMirrorFilter")
def delete_filter(call):
    id_ = call.params["TrafficMirrorFilterId"]
    FILTER.get(call, id_)
    if any(s["data"]["TrafficMirrorFilterId"] == id_ for s in SESSION.shelf(call).values()):
        raise Refuse("TrafficMirrorFilterInUse", f"Traffic mirror filter {id_} is in use")  # words not checked
    del FILTER.shelf(call)[id_]
    return {"TrafficMirrorFilterId": id_}


def mirror_rule(p, old=None):
    out = dict(old or {})
    out.update(pick(p, "TrafficDirection", "RuleAction", "DestinationCidrBlock", "SourceCidrBlock", "Description"))
    for k in ("RuleNumber", "Protocol"):
        if p.get(k) is not None:
            out[k] = int(p[k])
    for k in ("DestinationPortRange", "SourcePortRange"):
        if p.get(k):
            out[k] = {a: int(b) for a, b in p[k].items()}
    for k in p.get("RemoveFields") or []:
        name = {"destination-port-range": "DestinationPortRange", "source-port-range": "SourcePortRange"}
        out.pop({**name, "protocol": "Protocol", "description": "Description"}[k], None)
    return out


def rule_place(call, id_):
    for x in FILTER.shelf(call).values():
        for side in ("IngressFilterRules", "EgressFilterRules"):
            for r in x["data"][side]:
                if r["TrafficMirrorFilterRuleId"] == id_:
                    return x["data"][side], r
    raise Refuse(
        "InvalidTrafficMirrorFilterRuleId.NotFound", f"The traffic mirror filter rule ID '{id_}' does not exist"
    )


@instead("ec2", "CreateTrafficMirrorFilterRule")
def create_mirror_rule(call):
    x = FILTER.get(call, call.params["TrafficMirrorFilterId"])
    r = {"TrafficMirrorFilterRuleId": ec2_id("tmfr"), "TrafficMirrorFilterId": x["id"], **mirror_rule(call.params)}
    x["data"][f"{r['TrafficDirection'].capitalize()}FilterRules"].append(r)
    return with_token(call, {"TrafficMirrorFilterRule": r})


@instead("ec2", "ModifyTrafficMirrorFilterRule")
def modify_mirror_rule(call):
    side, r = rule_place(call, call.params["TrafficMirrorFilterRuleId"])
    side.remove(r)
    new = mirror_rule(call.params, r)
    side.append(new)
    return {"TrafficMirrorFilterRule": new}


@instead("ec2", "DescribeTrafficMirrorFilterRules")
def describe_mirror_rules(call):
    p, found = call.params, []
    for x in FILTER.shelf(call).values():
        if p.get("TrafficMirrorFilterId") in (None, x["id"]):
            found += x["data"]["IngressFilterRules"] + x["data"]["EgressFilterRules"]
    ids = p.get("TrafficMirrorFilterRuleIds")
    found = [r for r in found if (not ids or r["TrafficMirrorFilterRuleId"] in ids) and matches(r, p.get("Filters"))]
    return {"TrafficMirrorFilterRules": found}


@instead("ec2", "DeleteTrafficMirrorFilterRule")
def delete_mirror_rule(call):
    side, r = rule_place(call, call.params["TrafficMirrorFilterRuleId"])
    side.remove(r)
    return {"TrafficMirrorFilterRuleId": r["TrafficMirrorFilterRuleId"]}


def on_server(call, card):
    own = call.state().enis.get(card)
    if own is None:
        raise Refuse("InvalidNetworkInterfaceID.NotFound", f"The networkInterface ID '{card}' does not exist")
    if own.instance is None:
        raise Refuse("NetworkInterfaceNotSupported", f"{card} must be attached to a supported instance")


@instead("ec2", "CreateTrafficMirrorTarget")
def create_target(call):
    p = call.params
    if p.get("NetworkInterfaceId"):
        on_server(call, p["NetworkInterfaceId"])
    names = ("NetworkInterfaceId", "NetworkLoadBalancerArn", "GatewayLoadBalancerEndpointId")
    kind = dict(
        zip(names, ("network-interface", "network-load-balancer", "gateway-load-balancer-endpoint"), strict=True)
    )
    given = pick(p, *names)
    x = TARGET.make(
        call,
        "traffic-mirror-target",
        **given,
        Type=kind[next(iter(given))],
        Description=p.get("Description"),
        OwnerId=ACCOUNT,
    )
    return with_token(call, {"TrafficMirrorTarget": TARGET.view(x)})


@instead("ec2", "DescribeTrafficMirrorTargets")
def describe_targets(call):
    return TARGET.answer(call, "TrafficMirrorTargets", call.params.get("TrafficMirrorTargetIds"))


@instead("ec2", "DeleteTrafficMirrorTarget")
def delete_target(call):
    id_ = call.params["TrafficMirrorTargetId"]
    TARGET.get(call, id_)
    if any(s["data"]["TrafficMirrorTargetId"] == id_ for s in SESSION.shelf(call).values()):
        raise Refuse("TrafficMirrorTargetInUse", f"Traffic mirror target {id_} is in use")  # words not checked
    del TARGET.shelf(call)[id_]
    return {"TrafficMirrorTargetId": id_}


def mirror_session(p):
    out = pick(p, "TrafficMirrorTargetId", "TrafficMirrorFilterId", "Description")
    for k in ("PacketLength", "SessionNumber", "VirtualNetworkId"):
        if p.get(k) is not None:
            out[k] = int(p[k])
    return out


@instead("ec2", "CreateTrafficMirrorSession")
def create_session(call):
    p = call.params
    on_server(call, p["NetworkInterfaceId"])
    TARGET.get(call, p["TrafficMirrorTargetId"])
    FILTER.get(call, p["TrafficMirrorFilterId"])
    more = {"PacketLength": 8500, "VirtualNetworkId": 1 + secrets_number(), **mirror_session(p)}
    x = SESSION.make(
        call, "traffic-mirror-session", NetworkInterfaceId=p["NetworkInterfaceId"], OwnerId=ACCOUNT, **more
    )
    return with_token(call, {"TrafficMirrorSession": SESSION.view(x)})


def secrets_number():
    return int(uid()[:6], 16)


@instead("ec2", "ModifyTrafficMirrorSession")
def modify_session(call):
    x = SESSION.get(call, call.params["TrafficMirrorSessionId"])
    x["data"].update(mirror_session(call.params))
    for k in call.params.get("RemoveFields") or []:
        x["data"].pop({"packet-length": "PacketLength", "description": "Description"}.get(k, "VirtualNetworkId"), None)
    return {"TrafficMirrorSession": SESSION.view(x)}


@instead("ec2", "DescribeTrafficMirrorSessions")
def describe_sessions(call):
    return SESSION.answer(call, "TrafficMirrorSessions", call.params.get("TrafficMirrorSessionIds"))


@instead("ec2", "DeleteTrafficMirrorSession")
def delete_session(call):
    SESSION.get(call, call.params["TrafficMirrorSessionId"])
    del SESSION.shelf(call)[call.params["TrafficMirrorSessionId"]]
    return {"TrafficMirrorSessionId": call.params["TrafficMirrorSessionId"]}


# --- can A reach B? ---------------------------------------------------------------------------------------------------

PATH = Kind(
    "nip",
    "NetworkInsightsPathId",
    ("InvalidNetworkInsightsPathId.NotFound", "The networkInsightsPath ID '{}' does not exist"),
    **MIRRORS,
)
TEST = Kind(
    "nia",
    "NetworkInsightsAnalysisId",
    ("InvalidNetworkInsightsAnalysisId.NotFound", "The networkInsightsAnalysis ID '{}' does not exist"),
    state=None,
)
WORDS = {
    "eni": "network-interface",
    "i": "instance",
    "igw": "internet-gateway",
    "vpce": "vpc-endpoint",
    "vgw": "vpn-gateway",
}
WORDS.update({"tgw": "transit-gateway", "pcx": "vpc-peering-connection", "vpce-svc": "vpc-endpoint-service"})


def address(call, id_):
    if id_.startswith("arn:"):
        return id_
    return arn(call, f"{WORDS.get(id_.rsplit('-', 1)[0], 'network-interface')}/{id_}")


@instead("ec2", "CreateNetworkInsightsPath")
def create_path(call):
    p = call.params
    port = int(p["DestinationPort"]) if p.get("DestinationPort") is not None else None
    x = PATH.make(
        call,
        "network-insights-path",
        CreatedDate=now(),
        Source=p["Source"],
        SourceArn=address(call, p["Source"]),
        Destination=p.get("Destination"),
        DestinationArn=address(call, p["Destination"]) if p.get("Destination") else None,
        SourceIp=p.get("SourceIp"),
        DestinationIp=p.get("DestinationIp"),
        Protocol=p["Protocol"],
        DestinationPort=port,
    )
    x["data"]["NetworkInsightsPathArn"] = arn(call, "network-insights-path/" + x["id"])
    for k in ("FilterAtSource", "FilterAtDestination"):
        if p.get(k):
            x["data"][k] = numbers(p[k])
    if port is not None and "FilterAtSource" not in x["data"]:
        x["data"]["FilterAtSource"] = {"DestinationPortRange": {"FromPort": port, "ToPort": port}}
    return {"NetworkInsightsPath": PATH.view(x)}


def numbers(v):
    if isinstance(v, dict):
        return {k: int(x) if k in ("FromPort", "ToPort") else numbers(x) for k, x in v.items()}
    return v


@instead("ec2", "DescribeNetworkInsightsPaths")
def describe_paths(call):
    return PATH.answer(call, "NetworkInsightsPaths", call.params.get("NetworkInsightsPathIds"))


@instead("ec2", "DeleteNetworkInsightsPath")
def delete_path(call):
    id_ = call.params["NetworkInsightsPathId"]
    PATH.get(call, id_)
    if any(t["data"]["NetworkInsightsPathId"] == id_ for t in TEST.shelf(call).values()):
        raise Refuse("AnalysisExistsForNetworkInsightsPath", f"{id_} has analyses.")  # words not checked
    del PATH.shelf(call)[id_]
    return {"NetworkInsightsPathId": id_}


# from the documentation. The mock does not really look for a way: it says that there is one
@instead("ec2", "StartNetworkInsightsAnalysis")
def start_test(call):
    p = call.params
    PATH.get(call, p["NetworkInsightsPathId"])
    x = TEST.make(
        call,
        "network-insights-analysis",
        NetworkInsightsPathId=p["NetworkInsightsPathId"],
        StartDate=now(),
        FilterInArns=p.get("FilterInArns") or None,
    )
    x["data"]["NetworkInsightsAnalysisArn"] = arn(call, "network-insights-analysis/" + x["id"])
    return {"NetworkInsightsAnalysis": test(x)}


def test(x):
    ready = since(x["born"]) > TEST.wait
    out = {**TEST.view(x), "Status": "succeeded" if ready else "running"}
    return {**out, "NetworkPathFound": True} if ready else out


@instead("ec2", "DescribeNetworkInsightsAnalyses")
def describe_tests(call):
    if call.params.get("NetworkInsightsPathId"):
        call.params.setdefault("Filters", []).append(
            {"Name": "network-insights-path-id", "Values": [call.params["NetworkInsightsPathId"]]}
        )
    return TEST.answer(call, "NetworkInsightsAnalyses", call.params.get("NetworkInsightsAnalysisIds"), test)


@instead("ec2", "DeleteNetworkInsightsAnalysis")
def delete_test(call):
    TEST.get(call, call.params["NetworkInsightsAnalysisId"])
    del TEST.shelf(call)[call.params["NetworkInsightsAnalysisId"]]
    return {"NetworkInsightsAnalysisId": call.params["NetworkInsightsAnalysisId"]}


# --- rules for a whole region, reservations, permissions: from the documentation ---------------------------------------


@instead("ec2", "DescribeVpcBlockPublicAccessOptions", "ModifyVpcBlockPublicAccessOptions")
def closed(call):
    x = shelf(call, "closed").setdefault("all", {"mode": "off", "changed": now()})
    if call.params.get("InternetGatewayBlockMode"):
        x.update(mode=call.params["InternetGatewayBlockMode"], changed=now())
    return {
        "VpcBlockPublicAccessOptions": {
            "AwsAccountId": ACCOUNT,
            "AwsRegion": call.region,
            "State": "update-complete" if since(x["changed"]) > 1 else "update-in-progress",
            "InternetGatewayBlockMode": x["mode"],
            "LastUpdateTimestamp": x["changed"],
            "ManagedBy": "account",
            "ExclusionsAllowed": "allowed",
        }
    }


EXCEPT = Kind(
    "vpcbpa-exclude",
    "ExclusionId",
    ("InvalidVpcBlockPublicAccessExclusionId.NotFound", "The exclusion ID '{}' does not exist"),
    words=("create-in-progress", "create-complete", "delete-in-progress", "delete-complete"),
)


@instead("ec2", "CreateVpcBlockPublicAccessExclusion")
def create_exception(call):
    p = call.params
    what = address_of_net(call, p.get("SubnetId"), p.get("VpcId"))
    x = EXCEPT.make(
        call,
        "vpc-block-public-access-exclusion",
        InternetGatewayExclusionMode=p["InternetGatewayExclusionMode"],
        ResourceArn=what,
        CreationTimestamp=now(),
        LastUpdateTimestamp=now(),
    )
    return {"VpcBlockPublicAccessExclusion": EXCEPT.view(x)}


def address_of_net(call, subnet, vpc):
    if subnet:
        return arn(call, "subnet/" + call.state().get_subnet(subnet).id)
    return arn(call, "vpc/" + call.state().get_vpc(vpc).id)


@instead("ec2", "DescribeVpcBlockPublicAccessExclusions")
def describe_exceptions(call):
    return EXCEPT.answer(call, "VpcBlockPublicAccessExclusions", call.params.get("ExclusionIds"))


@instead("ec2", "ModifyVpcBlockPublicAccessExclusion")
def modify_exception(call):
    x = EXCEPT.get(call, call.params["ExclusionId"], alive=True)
    x["data"].update(
        InternetGatewayExclusionMode=call.params["InternetGatewayExclusionMode"], LastUpdateTimestamp=now()
    )
    return {"VpcBlockPublicAccessExclusion": {**EXCEPT.view(x), "State": "update-in-progress"}}


@instead("ec2", "DeleteVpcBlockPublicAccessExclusion")
def delete_exception(call):
    return {"VpcBlockPublicAccessExclusion": EXCEPT.view(EXCEPT.drop(call, call.params["ExclusionId"]))}


KEPT = Kind(
    "scr",
    "SubnetCidrReservationId",
    ("InvalidSubnetCidrReservationID.NotFound", "The ID '{}' does not exist"),
    **MIRRORS,
)


@instead("ec2", "CreateSubnetCidrReservation")
def reserve(call):
    p = call.params
    subnet = call.state().get_subnet(p["SubnetId"])
    if ":" not in p["Cidr"] and not ipaddress.ip_network(p["Cidr"]).subnet_of(ipaddress.ip_network(subnet.cidr_block)):
        raise Refuse("InvalidParameterValue", f"The CIDR '{p['Cidr']}' is not in the subnet.")  # words not checked
    x = KEPT.make(
        call,
        "subnet-cidr-reservation",
        **pick(p, "SubnetId", "Cidr", "ReservationType", "Description"),
        OwnerId=ACCOUNT,
    )
    return {"SubnetCidrReservation": KEPT.view(x)}


@instead("ec2", "GetSubnetCidrReservations")
def reservations(call):
    found = [KEPT.view(x) for x in KEPT.shelf(call).values() if x["data"]["SubnetId"] == call.params["SubnetId"]]
    six = [x for x in found if ":" in x["Cidr"]]
    return {"SubnetIpv4CidrReservations": [x for x in found if x not in six], "SubnetIpv6CidrReservations": six}


@instead("ec2", "DeleteSubnetCidrReservation")
def release(call):
    x = KEPT.get(call, call.params["SubnetCidrReservationId"])
    del KEPT.shelf(call)[x["id"]]
    return {"DeletedSubnetCidrReservation": KEPT.view(x)}


CARD = Kind(
    "eni-perm",
    "NetworkInterfacePermissionId",
    ("InvalidPermissionID.NotFound", "The permission ID '{}' does not exist"),
    **MIRRORS,
)


@instead("ec2", "CreateNetworkInterfacePermission")
def allow_card(call):
    p = call.params
    if p.get("AwsAccountId") not in (None, ACCOUNT):  # AWS must allow the other account first, on request
        text = f"The account {p['AwsAccountId']} is not permitted to receive cross account permissions."
        raise Refuse("OperationNotPermitted", text)
    x = CARD.make(
        call,
        **pick(p, "NetworkInterfaceId", "AwsAccountId", "AwsService", "Permission"),
        PermissionState={"State": "GRANTED"},
    )
    return {"InterfacePermission": CARD.view(x, tags=False)}


@instead("ec2", "DescribeNetworkInterfacePermissions")
def allowed_cards(call):
    ids = call.params.get("NetworkInterfacePermissionIds")
    found = [{k: v for k, v in d.items() if k != "Tags"} for d in CARD.all(call, ids)]
    return {"NetworkInterfacePermissions": found}


@instead("ec2", "DeleteNetworkInterfacePermission")
def forbid_card(call):
    CARD.get(call, call.params["NetworkInterfacePermissionId"])
    del CARD.shelf(call)[call.params["NetworkInterfacePermissionId"]]
    return {"Return": True}


@instead("ec2", "AssociateSecurityGroupVpc", "DisassociateSecurityGroupVpc")
def group_elsewhere(call):
    p, things = call.params, shelf(call, "groups elsewhere")
    call.state().get_vpc(p["VpcId"])
    key = (p["GroupId"], p["VpcId"])
    if call.operation[0] == "A":
        things[key] = {"born": now(), "gone": None}
        return {"State": "associating"}
    if key not in things or things[key]["gone"]:
        raise Refuse(
            "InvalidAssociation.NotFound", f"{p['GroupId']} is not associated with {p['VpcId']}."
        )  # words not checked
    things[key]["gone"] = now()
    return {"State": "disassociating"}


@instead("ec2", "DescribeSecurityGroupVpcAssociations")
def groups_elsewhere(call):
    found = []
    for (group, vpc), v in shelf(call, "groups elsewhere").items():
        if v["gone"]:
            state = "disassociating" if since(v["gone"]) <= 1 else "disassociated"
        else:
            state = "associated" if since(v["born"]) > 1 else "associating"
        if state != "disassociated":
            found.append(
                {"GroupId": group, "VpcId": vpc, "VpcOwnerId": ACCOUNT, "State": state, "GroupOwnerId": ACCOUNT}
            )
    return {"SecurityGroupVpcAssociations": [d for d in found if matches(d, call.params.get("Filters"))]}


@instead("ec2", "ModifyAddressAttribute", "ResetAddressAttribute")
def name_of_address(call):
    p, names = call.params, shelf(call, "names of addresses")
    own = next((a for a in call.state().addresses if a.allocation_id == p["AllocationId"]), None)
    if own is None:
        raise Refuse("InvalidAllocationID.NotFound", f"The allocation ID '{p['AllocationId']}' does not exist")
    if call.operation[0] == "M":
        names[own.allocation_id] = p["DomainName"].rstrip(".") + "."
    else:
        names.pop(own.allocation_id, None)
    return {"Address": {"PublicIp": own.public_ip, "AllocationId": own.allocation_id, **pointer(names, own)}}


def pointer(names, own):
    return {"PtrRecord": names[own.allocation_id]} if own.allocation_id in names else {}


@before("ec2", "DescribeAddressesAttribute")
def names_of_addresses(call):
    names = shelf(call, "names of addresses")
    if names:
        from ..layer import Ready

        ids = call.params.get("AllocationIds")
        found = [a for a in call.state().addresses if a.allocation_id in names and (not ids or a.allocation_id in ids)]
        raise Ready(
            {
                "Addresses": [
                    {"PublicIp": a.public_ip, "AllocationId": a.allocation_id, **pointer(names, a)} for a in found
                ]
            }
        )


# --- route servers: from the documentation ----------------------------------------------------------------------------

SERVER = Kind(
    "rs", "RouteServerId", ("InvalidRouteServerId.NotFound", "The route server ID '{}' does not exist"), seen=0
)
STOP = Kind(
    "rse", "RouteServerEndpointId", ("InvalidRouteServerEndpointId.NotFound", "The ID '{}' does not exist"), seen=0
)
NEIGHBOUR = Kind(
    "rsp",
    "RouteServerPeerId",
    ("InvalidRouteServerPeerId.NotFound", "The route server peer ID '{}' does not exist"),
    seen=0,
)


@instead("ec2", "CreateRouteServer")
def create_server(call):
    p = call.params
    keep = p.get("PersistRoutes") or "disable"
    x = SERVER.make(
        call,
        "route-server",
        AmazonSideAsn=int(p["AmazonSideAsn"]),
        PersistRoutesState="enabled" if keep == "enable" else "disabled",
        PersistRoutesDuration=int(p["PersistRoutesDuration"]) if p.get("PersistRoutesDuration") else None,
        SnsNotificationsEnabled=yes(p.get("SnsNotificationsEnabled")),
    )
    return {"RouteServer": SERVER.view(x)}


@instead("ec2", "DescribeRouteServers")
def describe_servers(call):
    return SERVER.answer(call, "RouteServers", call.params.get("RouteServerIds"))


@instead("ec2", "ModifyRouteServer")
def modify_server(call):
    p = call.params
    x = SERVER.get(call, p["RouteServerId"], alive=True)
    if p.get("PersistRoutes"):
        x["data"]["PersistRoutesState"] = "enabled" if p["PersistRoutes"] == "enable" else "disabled"
    if p.get("PersistRoutesDuration"):
        x["data"]["PersistRoutesDuration"] = int(p["PersistRoutesDuration"])
    if "SnsNotificationsEnabled" in p:
        x["data"]["SnsNotificationsEnabled"] = yes(p["SnsNotificationsEnabled"])
    return {"RouteServer": {**SERVER.view(x), "State": "modifying"}}


@instead("ec2", "DeleteRouteServer")
def delete_server(call):
    return {"RouteServer": SERVER.view(SERVER.drop(call, call.params["RouteServerId"]))}


def server_link(add, remove, listing, kind, field, one, many, words):
    @instead("ec2", add)
    def join(call):
        p = call.params
        SERVER.get(call, p["RouteServerId"], alive=True)
        shelf(call, kind)[p["RouteServerId"], p[field]] = {"born": now()}
        return {one: {"RouteServerId": p["RouteServerId"], field: p[field], "State": words[0]}}

    @instead("ec2", remove)
    def leave(call):
        p = call.params
        shelf(call, kind).pop((p["RouteServerId"], p[field]), None)
        return {one: {"RouteServerId": p["RouteServerId"], field: p[field], "State": words[2]}}

    @instead("ec2", listing)
    def answer(call):
        out = []
        for (server, other), v in shelf(call, kind).items():
            if server == call.params["RouteServerId"] and call.params.get(field) in (None, other):
                state = words[1] if since(v["born"]) > 1 else words[0]
                out.append({"RouteServerId": server, field: other, "State": state})
        return {many: out}


server_link(
    "AssociateRouteServer",
    "DisassociateRouteServer",
    "GetRouteServerAssociations",
    "server nets",
    "VpcId",
    "RouteServerAssociation",
    "RouteServerAssociations",
    ("associating", "associated", "disassociating"),
)
server_link(
    "EnableRouteServerPropagation",
    "DisableRouteServerPropagation",
    "GetRouteServerPropagations",
    "server tables",
    "RouteTableId",
    "RouteServerPropagation",
    "RouteServerPropagations",
    ("pending", "available", "deleting"),
)


@instead("ec2", "CreateRouteServerEndpoint")
def create_stop(call):
    p = call.params
    SERVER.get(call, p["RouteServerId"], alive=True)
    subnet = call.state().get_subnet(p["SubnetId"])
    card = call.state().create_network_interface(subnet, None)
    x = STOP.make(
        call,
        "route-server-endpoint",
        RouteServerId=p["RouteServerId"],
        VpcId=subnet.vpc_id,
        SubnetId=subnet.id,
        EniId=card.id,
        EniAddress=card.private_ip_address,
    )
    return {"RouteServerEndpoint": STOP.view(x)}


@instead("ec2", "DescribeRouteServerEndpoints")
def describe_stops(call):
    return STOP.answer(call, "RouteServerEndpoints", call.params.get("RouteServerEndpointIds"))


@instead("ec2", "DeleteRouteServerEndpoint")
def delete_stop(call):
    x = STOP.drop(call, call.params["RouteServerEndpointId"])
    call.state().enis.pop(x["data"]["EniId"], None)
    return {"RouteServerEndpoint": STOP.view(x)}


@instead("ec2", "CreateRouteServerPeer")
def create_neighbour(call):
    p = call.params
    stop = STOP.get(call, p["RouteServerEndpointId"], alive=True)["data"]
    options = p.get("BgpOptions") or {}
    x = NEIGHBOUR.make(
        call,
        "route-server-peer",
        RouteServerEndpointId=p["RouteServerEndpointId"],
        RouteServerId=stop["RouteServerId"],
        VpcId=stop["VpcId"],
        SubnetId=stop["SubnetId"],
        EndpointEniId=stop["EniId"],
        EndpointEniAddress=stop["EniAddress"],
        PeerAddress=p["PeerAddress"],
        BgpOptions={
            "PeerAsn": int(options["PeerAsn"]),
            "PeerLivenessDetection": options.get("PeerLivenessDetection") or "bgp-keepalive",
        },
        BgpStatus={"Status": "down"},
        BfdStatus={"Status": "down"},
    )
    return {"RouteServerPeer": NEIGHBOUR.view(x)}


@instead("ec2", "DescribeRouteServerPeers")
def describe_neighbours(call):
    return NEIGHBOUR.answer(call, "RouteServerPeers", call.params.get("RouteServerPeerIds"))


@instead("ec2", "DeleteRouteServerPeer")
def delete_neighbour(call):
    return {"RouteServerPeer": NEIGHBOUR.view(NEIGHBOUR.drop(call, call.params["RouteServerPeerId"]))}


# --- Verified Access: from the documentation --------------------------------------------------------------------------

PLACE = Kind(
    "vai",
    "VerifiedAccessInstanceId",
    ("InvalidVerifiedAccessInstanceId.NotFound", "The ID '{}' does not exist"),
    **MIRRORS,
)
TRUST = Kind(
    "vatp",
    "VerifiedAccessTrustProviderId",
    ("InvalidVerifiedAccessTrustProviderId.NotFound", "The ID '{}' does not exist"),
    **MIRRORS,
)
GROUP = Kind(
    "vagr", "VerifiedAccessGroupId", ("InvalidVerifiedAccessGroupId.NotFound", "The ID '{}' does not exist"), **MIRRORS
)
GATE = Kind(
    "vae",
    "VerifiedAccessEndpointId",
    ("InvalidVerifiedAccessEndpointId.NotFound", "The ID '{}' does not exist"),
    state="Status",
    words=("pending", "active", "deleting", "deleted"),
    wrap=lambda word: {"Code": word},
    seen=0,
)


def stamp():
    return now().strftime("%Y-%m-%dT%H:%M:%S")


def secured(p, old=None):
    asked = p.get("SseSpecification") or {}
    if old and not asked:
        return old
    out = {"CustomerManagedKeyEnabled": yes(asked.get("CustomerManagedKeyEnabled"))}
    return {**out, **pick(asked, "KmsKeyArn")}


@instead("ec2", "CreateVerifiedAccessInstance")
def create_place(call):
    p = call.params
    x = PLACE.make(
        call,
        "verified-access-instance",
        Description=p.get("Description") or "",
        CreationTime=stamp(),
        LastUpdatedTime=stamp(),
        FipsEnabled=yes(p.get("FIPSEnabled")),
    )
    if p.get("CidrEndpointsCustomSubDomain"):
        names = [f"ns-{n}.awsdns-{n:02d}.com" for n in (11, 22, 33, 44)]
        x["data"]["CidrEndpointsCustomSubDomain"] = {
            "SubDomain": p["CidrEndpointsCustomSubDomain"],
            "Nameservers": names,
        }
    x["trusts"] = []
    return with_token(call, {"VerifiedAccessInstance": access_place(call, x)})


def access_place(call, x):
    short = (
        "VerifiedAccessTrustProviderId",
        "Description",
        "TrustProviderType",
        "UserTrustProviderType",
        "DeviceTrustProviderType",
    )
    out = PLACE.view(x)
    out["VerifiedAccessTrustProviders"] = [pick(TRUST.view(TRUST.get(call, t)), *short) for t in x["trusts"]]
    return out


@instead("ec2", "DescribeVerifiedAccessInstances")
def describe_places(call):
    ids = call.params.get("VerifiedAccessInstanceIds")
    return PLACE.answer(call, "VerifiedAccessInstances", ids, lambda x: access_place(call, x))


@instead("ec2", "ModifyVerifiedAccessInstance")
def modify_place(call):
    x = PLACE.get(call, call.params["VerifiedAccessInstanceId"])
    x["data"].update(pick(call.params, "Description"), LastUpdatedTime=stamp())
    return {"VerifiedAccessInstance": access_place(call, x)}


@instead("ec2", "DeleteVerifiedAccessInstance")
def delete_place(call):
    x = PLACE.get(call, call.params["VerifiedAccessInstanceId"])
    if x["trusts"] or any(g["data"]["VerifiedAccessInstanceId"] == x["id"] for g in GROUP.shelf(call).values()):
        raise Refuse("DependencyViolation", f"{x['id']} has dependencies and cannot be deleted.")  # words not checked
    del PLACE.shelf(call)[x["id"]]
    return {"VerifiedAccessInstance": access_place(call, x)}


@instead(
    "ec2", "DescribeVerifiedAccessInstanceLoggingConfigurations", "ModifyVerifiedAccessInstanceLoggingConfiguration"
)
def access_logs(call):
    p, found = call.params, []
    off = {"Enabled": False}
    ids = p.get("VerifiedAccessInstanceIds") or (
        [p["VerifiedAccessInstanceId"]] if p.get("VerifiedAccessInstanceId") else None
    )
    for x in PLACE.shelf(call).values():
        if ids and x["id"] not in ids:
            continue
        logs = x.setdefault("logs", {"S3": dict(off), "CloudWatchLogs": dict(off), "KinesisDataFirehose": dict(off)})
        for k, v in (p.get("AccessLogs") or {}).items():
            if isinstance(v, dict):
                logs[k] = {a: yes(b) if a == "Enabled" else b for a, b in v.items()}
            else:
                logs[k] = yes(v) if k == "IncludeTrustContext" else v
        for k in ("S3", "CloudWatchLogs", "KinesisDataFirehose"):
            if logs[k]["Enabled"]:
                logs[k]["DeliveryStatus"] = {"Code": "success"}
        logs.setdefault("LogVersion", "ocsf-1.0.0-rc.2")
        found.append({"VerifiedAccessInstanceId": x["id"], "AccessLogs": deepcopy(logs)})
    return {"LoggingConfiguration": found[0]} if call.operation[0] == "M" else {"LoggingConfigurations": found}


@instead("ec2", "CreateVerifiedAccessTrustProvider")
def create_trust(call):
    p = call.params
    names = (
        "TrustProviderType",
        "UserTrustProviderType",
        "DeviceTrustProviderType",
        "PolicyReferenceName",
        "DeviceOptions",
    )
    x = TRUST.make(
        call,
        "verified-access-trust-provider",
        **pick(p, *names),
        Description=p.get("Description") or "",
        CreationTime=stamp(),
        LastUpdatedTime=stamp(),
        SseSpecification=secured(p),
    )
    for k in ("OidcOptions", "NativeApplicationOidcOptions"):
        if p.get(k):
            x["data"][k] = {a: b for a, b in p[k].items() if a != "ClientSecret"}
    return with_token(call, {"VerifiedAccessTrustProvider": TRUST.view(x)})


@instead("ec2", "DescribeVerifiedAccessTrustProviders")
def describe_trusts(call):
    return TRUST.answer(call, "VerifiedAccessTrustProviders", call.params.get("VerifiedAccessTrustProviderIds"))


@instead("ec2", "ModifyVerifiedAccessTrustProvider")
def modify_trust(call):
    x = TRUST.get(call, call.params["VerifiedAccessTrustProviderId"])
    x["data"].update(pick(call.params, "Description", "DeviceOptions"), LastUpdatedTime=stamp())
    if call.params.get("OidcOptions"):
        new = {a: b for a, b in call.params["OidcOptions"].items() if a != "ClientSecret"}
        x["data"]["OidcOptions"] = {**x["data"].get("OidcOptions", {}), **new}
    x["data"]["SseSpecification"] = secured(call.params, x["data"]["SseSpecification"])
    return {"VerifiedAccessTrustProvider": TRUST.view(x)}


@instead("ec2", "DeleteVerifiedAccessTrustProvider")
def delete_trust(call):
    x = TRUST.get(call, call.params["VerifiedAccessTrustProviderId"])
    if any(x["id"] in i["trusts"] for i in PLACE.shelf(call).values()):
        raise Refuse("DependencyViolation", f"{x['id']} has dependencies and cannot be deleted.")  # words not checked
    del TRUST.shelf(call)[x["id"]]
    return {"VerifiedAccessTrustProvider": TRUST.view(x)}


@instead("ec2", "AttachVerifiedAccessTrustProvider", "DetachVerifiedAccessTrustProvider")
def trust_link(call):
    x = PLACE.get(call, call.params["VerifiedAccessInstanceId"])
    t = TRUST.get(call, call.params["VerifiedAccessTrustProviderId"])
    x["trusts"] = [i for i in x["trusts"] if i != t["id"]] + ([t["id"]] if call.operation[0] == "A" else [])
    return {"VerifiedAccessTrustProvider": TRUST.view(t), "VerifiedAccessInstance": access_place(call, x)}


@instead("ec2", "CreateVerifiedAccessGroup")
def create_group(call):
    p = call.params
    PLACE.get(call, p["VerifiedAccessInstanceId"])
    x = GROUP.make(
        call,
        "verified-access-group",
        VerifiedAccessInstanceId=p["VerifiedAccessInstanceId"],
        Description=p.get("Description") or "",
        Owner=ACCOUNT,
        CreationTime=stamp(),
        LastUpdatedTime=stamp(),
        SseSpecification=secured(p),
    )
    x["data"]["VerifiedAccessGroupArn"] = arn(call, "verified-access-group/" + x["id"])
    x["policy"] = p.get("PolicyDocument")
    return with_token(call, {"VerifiedAccessGroup": GROUP.view(x)})


@instead("ec2", "DescribeVerifiedAccessGroups")
def describe_groups(call):
    return GROUP.answer(call, "VerifiedAccessGroups", call.params.get("VerifiedAccessGroupIds"))


@instead("ec2", "ModifyVerifiedAccessGroup")
def modify_group(call):
    x = GROUP.get(call, call.params["VerifiedAccessGroupId"])
    x["data"].update(pick(call.params, "Description", "VerifiedAccessInstanceId"), LastUpdatedTime=stamp())
    return {"VerifiedAccessGroup": GROUP.view(x)}


@instead("ec2", "DeleteVerifiedAccessGroup")
def delete_group(call):
    x = GROUP.get(call, call.params["VerifiedAccessGroupId"])
    if any(e["data"]["VerifiedAccessGroupId"] == x["id"] and not e["gone"] for e in GATE.shelf(call).values()):
        raise Refuse("DependencyViolation", f"{x['id']} has dependencies and cannot be deleted.")  # words not checked
    del GROUP.shelf(call)[x["id"]]
    return {"VerifiedAccessGroup": GROUP.view(x)}


def access_policy(kind, id_, *operations):
    @instead("ec2", *operations)
    def answer(call):
        p = call.params
        x = kind.get(call, p[id_])
        if call.operation.startswith("Modify"):
            x["policy"] = p.get("PolicyDocument") if yes(p.get("PolicyEnabled", "true")) else None
            x["data"]["SseSpecification"] = secured(p, x["data"].get("SseSpecification"))
        out = {"PolicyEnabled": bool(x["policy"]), **({"PolicyDocument": x["policy"]} if x["policy"] else {})}
        return (
            {**out, "SseSpecification": x["data"]["SseSpecification"]} if call.operation.startswith("Modify") else out
        )


access_policy(GROUP, "VerifiedAccessGroupId", "GetVerifiedAccessGroupPolicy", "ModifyVerifiedAccessGroupPolicy")
access_policy(GATE, "VerifiedAccessEndpointId", "GetVerifiedAccessEndpointPolicy", "ModifyVerifiedAccessEndpointPolicy")


@instead("ec2", "CreateVerifiedAccessEndpoint")
def create_gate(call):
    p = call.params
    group = GROUP.get(call, p["VerifiedAccessGroupId"])
    if p.get("DomainCertificateArn") and p["DomainCertificateArn"] not in backend("acm", call.region)._certificates:
        raise Refuse(
            "InvalidParameterValue", f"Certificate {p['DomainCertificateArn']} does not exist"
        )  # words not checked
    names = ("VerifiedAccessGroupId", "ApplicationDomain", "EndpointType", "AttachmentType", "DomainCertificateArn")
    more = ("SecurityGroupIds", "LoadBalancerOptions", "NetworkInterfaceOptions", "RdsOptions", "CidrOptions")
    x = GATE.make(
        call,
        "verified-access-endpoint",
        VerifiedAccessInstanceId=group["data"]["VerifiedAccessInstanceId"],
        **json.loads(json.dumps(pick(p, *names, *more))),
        Description=p.get("Description") or "",
        CreationTime=stamp(),
        LastUpdatedTime=stamp(),
        SseSpecification=secured(p),
    )
    d = x["data"]
    d["DeviceValidationDomain"] = f"{uid()[:12]}.{call.region}.verified-access.amazonaws.com"
    if p.get("EndpointDomainPrefix"):
        d["EndpointDomain"] = (
            f"{p['EndpointDomainPrefix']}.{x['id']}.vai.prod.verified-access.{call.region}.amazonaws.com"
        )
    x["policy"] = p.get("PolicyDocument")
    return with_token(call, {"VerifiedAccessEndpoint": GATE.view(x)})


@instead("ec2", "DescribeVerifiedAccessEndpoints")
def describe_gates(call):
    p = call.params
    found = GATE.all(call, p.get("VerifiedAccessEndpointIds"))
    for k in ("VerifiedAccessInstanceId", "VerifiedAccessGroupId"):
        found = [d for d in found if p.get(k) in (None, d[k])]
    part, more = page(call, found, "MaxResults")
    return {"VerifiedAccessEndpoints": part, **more}


@instead("ec2", "ModifyVerifiedAccessEndpoint")
def modify_gate(call):
    p = call.params
    x = GATE.get(call, p["VerifiedAccessEndpointId"], alive=True)
    x["data"].update(pick(p, "Description", "VerifiedAccessGroupId"), LastUpdatedTime=stamp())
    for k in ("LoadBalancerOptions", "NetworkInterfaceOptions", "RdsOptions", "CidrOptions"):
        if p.get(k):
            x["data"][k] = {**x["data"].get(k, {}), **deepcopy(p[k])}
    return with_token(call, {"VerifiedAccessEndpoint": GATE.view(x)})


@instead("ec2", "DeleteVerifiedAccessEndpoint")
def delete_gate(call):
    return with_token(
        call, {"VerifiedAccessEndpoint": GATE.view(GATE.drop(call, call.params["VerifiedAccessEndpointId"]))}
    )
