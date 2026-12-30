"""Networks that are connected: peering, and transit gateways with their attachments, route tables and routes."""

import ipaddress
from datetime import timedelta

from ..layer import ACCOUNT, Ready, Refuse, after, before, instead, now
from ..shelves import arn, deepcopy, shelf, since
from ..things import Kind, matches, page, with_token
from .network import one_or_all

# --- peering ----------------------------------------------------------------------------------------------------------

NOTHING = {
    "AllowDnsResolutionFromRemoteVpc": False,
    "AllowEgressFromLocalClassicLinkToRemoteVpc": False,
    "AllowEgressFromLocalVpcToRemoteClassicLink": False,
    "AllowMultipathResilience": False,
}


@after("ec2", "CreateVpcPeeringConnection", "AcceptVpcPeeringConnection", "DescribeVpcPeeringConnections")
def peerings(call):
    """The other side shows its addresses only when it has accepted, and nobody does after the end."""
    for x in one_or_all(call, "VpcPeeringConnection", "VpcPeeringConnections"):
        own = call.state().vpc_pcxs.get(x["VpcPeeringConnectionId"])
        code = x["Status"]["Code"]
        x["MultipathResilienceStatus"] = "disabled"
        if call.operation == "AcceptVpcPeeringConnection":
            x["Status"], x["Tags"] = {"Code": "provisioning", "Message": "Provisioning"}, []
        for side, vpc, options in (
            ("RequesterVpcInfo", own and own.vpc, own and own.requester_options),
            ("AccepterVpcInfo", own and own.peer_vpc, own and own.accepter_options),
        ):
            info = x[side]
            open_ = code in ("active", "provisioning") or side[0] == "R" and code != "deleted"
            for k in ("CidrBlock", "CidrBlockSet", "PeeringOptions", "Ipv6CidrBlockSet"):
                info.pop(k, None)
            if open_ and vpc is not None:
                blocks = [a["cidr_block"] for a in vpc.get_cidr_block_association_set()]
                six = [a["cidr_block"] for a in vpc.get_cidr_block_association_set(ipv6=True)]
                info.update(CidrBlock=vpc.cidr_block, CidrBlockSet=[{"CidrBlock": b} for b in blocks])
                if six:
                    info["Ipv6CidrBlockSet"] = [{"Ipv6CidrBlock": b} for b in six]
                info["PeeringOptions"] = {
                    k: str(v).lower() == "true" for k, v in {**NOTHING, **(options or {})}.items() if k in NOTHING
                }
        if code in ("initiating-request", "pending-acceptance"):
            born = shelf(call, "peering").setdefault(x["VpcPeeringConnectionId"], now())
            x["ExpirationTime"] = (born + timedelta(days=7)).replace(microsecond=0)
        else:
            x.pop("ExpirationTime", None)


@before("ec2", "ModifyVpcPeeringConnectionOptions")
def names_over_peering(call):
    own = call.state().vpc_pcxs.get(call.params["VpcPeeringConnectionId"])
    if own is None:
        return
    asked = [
        (call.params.get("RequesterPeeringConnectionOptions") or {}, own.vpc),
        (call.params.get("AccepterPeeringConnectionOptions") or {}, own.peer_vpc),
    ]
    for options, vpc in asked:
        wanted = str(options.get("AllowDnsResolutionFromRemoteVpc", "")).lower() == "true"
        if wanted and str(vpc.enable_dns_hostnames).lower() != "true":
            raise Refuse(
                "InvalidVpcPeeringConnectionState.DnsHostnamesDisabled",
                f"Public Hostnames are disabled for: {vpc.id}",
            )


# --- transit gateways -------------------------------------------------------------------------------------------------

GATE = Kind(
    "tgw",
    "TransitGatewayId",
    ("InvalidTransitGatewayID.NotFound", "Transit Gateway {} was deleted or does not exist."),
    seen=3600,
)
LINK = Kind(
    "tgw-attach",
    "TransitGatewayAttachmentId",
    ("InvalidTransitGatewayAttachmentID.NotFound", "Transit Gateway Attachment {} was deleted or does not exist."),
    seen=3600,
)
TABLE = Kind(
    "tgw-rtb",
    "TransitGatewayRouteTableId",
    ("InvalidRouteTableID.NotFound", "Transit Gateway Route Table {} was deleted or does not exist."),
    seen=0,
)
OPTIONS = {
    "AmazonSideAsn": 64512,
    "AutoAcceptSharedAttachments": "disable",
    "DefaultRouteTableAssociation": "enable",
    "DefaultRouteTablePropagation": "enable",
    "VpnEcmpSupport": "enable",
    "DnsSupport": "enable",
    "SecurityGroupReferencingSupport": "disable",
    "MulticastSupport": "disable",
}


def links(call):  # (table, attachment): {"born", "gone"}
    return shelf(call, "tgw associations"), shelf(call, "tgw propagations")


def routes_of(call, table):
    return shelf(call, "tgw routes " + table)


def new_table(call, gate, default=(False, False), tags=None):
    x = TABLE.make(
        call,
        "transit-gateway-route-table",
        TransitGatewayId=gate,
        DefaultAssociationRouteTable=default[0],
        DefaultPropagationRouteTable=default[1],
        CreationTime=now(),
    )
    if tags is not None:
        x["tags"] = tags
    return x


@instead("ec2", "CreateTransitGateway")
def create_gate(call):
    asked = call.params.get("Options") or {}
    options = {**OPTIONS, **{k: v for k, v in asked.items() if v is not None}}
    options["AmazonSideAsn"] = int(options["AmazonSideAsn"])
    options["EncryptionSupport"] = {"EncryptionState": "disabled"}
    own = call.state().create_transit_gateway(call.params.get("Description"), {}, [])  # routes look for it there
    x = GATE.make(
        call,
        "transit-gateway",
        id=own.id,
        TransitGatewayArn=arn(call, "transit-gateway/" + own.id),
        OwnerId=ACCOUNT,
        Description=call.params.get("Description"),
        CreationTime=now(),
        Options=options,
    )
    joins, spreads = (options[k] == "enable" for k in ("DefaultRouteTableAssociation", "DefaultRouteTablePropagation"))
    if joins or spreads:
        t = new_table(call, own.id, (joins, spreads), [])
        if joins:
            options["AssociationDefaultRouteTableId"] = t["id"]
        if spreads:
            options["PropagationDefaultRouteTableId"] = t["id"]
    return {"TransitGateway": GATE.view(x)}


@instead("ec2", "DescribeTransitGateways")
def describe_gates(call):
    return GATE.answer(call, "TransitGateways", call.params.get("TransitGatewayIds"))


@instead("ec2", "ModifyTransitGateway")
def modify_gate(call):
    x = GATE.get(call, call.params["TransitGatewayId"], alive=True)
    asked, options = call.params.get("Options") or {}, x["data"]["Options"]
    for word in ("Association", "Propagation"):
        table, switch = asked.get(word + "DefaultRouteTableId"), "DefaultRouteTable" + word
        if table and (asked.get(switch) or options[switch]) == "disable":
            text = f"disable {switch} conflicts with {word}DefaultRouteTableId {table}"
            raise Refuse("InvalidParameterCombination", text)
    if call.params.get("Description") is not None:
        x["data"]["Description"] = call.params["Description"]
    blocks = set(options.get("TransitGatewayCidrBlocks") or []) | set(
        asked.pop("AddTransitGatewayCidrBlocks", None) or []
    )
    blocks -= set(asked.pop("RemoveTransitGatewayCidrBlocks", None) or [])
    options.update({k: v for k, v in asked.items() if v is not None})
    options.pop("TransitGatewayCidrBlocks", None)
    if blocks:
        options["TransitGatewayCidrBlocks"] = sorted(blocks)
    for t in TABLE.shelf(call).values():
        if t["data"]["TransitGatewayId"] == x["id"]:
            for word in ("Association", "Propagation"):
                t["data"][f"Default{word}RouteTable"] = options.get(word + "DefaultRouteTableId") == t["id"]
    return {"TransitGateway": GATE.view(x, tags=False)}


@instead("ec2", "DeleteTransitGateway")
def delete_gate(call):
    id_ = call.params["TransitGatewayId"]
    GATE.get(call, id_, alive=True)
    left = [x for x in LINK.shelf(call).values() if x["data"]["TransitGatewayId"] == id_ and LINK.word(x) != "deleted"]
    if left:
        raise Refuse(
            "IncorrectState",
            f"{id_} has non-deleted VPC Attachments: {', '.join(x['id'] for x in left)}.",
        )
    x = GATE.drop(call, id_)
    for t in TABLE.shelf(call).values():
        if t["data"]["TransitGatewayId"] == id_:
            t["gone"] = t["gone"] or now()
    call.state().transit_gateways.pop(id_, None)
    return {"TransitGateway": GATE.view(x, tags=False)}


# --- attachments ------------------------------------------------------------------------------------------------------


def attach(call, gate, kind, resource, **data):
    """Something joins the gateway. If the gateway has a table for everybody, it is used."""
    options = GATE.get(call, gate, alive=True)["data"]["Options"]
    x = LINK.make(call, "transit-gateway-attachment", TransitGatewayId=gate, CreationTime=now(), **data)
    x["kind"], x["resource"] = kind, resource
    joins, spreads = links(call)
    if options.get("AssociationDefaultRouteTableId"):
        joins[options["AssociationDefaultRouteTableId"], x["id"]] = {"born": now(), "gone": None}
    if options.get("PropagationDefaultRouteTableId"):
        spreads[options["PropagationDefaultRouteTableId"], x["id"]] = {"born": now(), "gone": None}
    return x


def table_of(call, id_):
    return next((t for (t, a), v in links(call)[0].items() if a == id_ and not v["gone"]), None)


@instead("ec2", "CreateTransitGatewayVpcAttachment")
def create_vpc_link(call):
    p, ec2 = call.params, call.state()
    ec2.get_vpc(p["VpcId"])
    for s in p["SubnetIds"]:
        ec2.get_subnet(s)
    if any(
        x["resource"] == p["VpcId"] and x["data"]["TransitGatewayId"] == p["TransitGatewayId"] and not x["gone"]
        for x in LINK.shelf(call).values()
    ):
        raise Refuse(
            "DuplicateTransitGatewayAttachment",
            f"{p['TransitGatewayId']} has non-deleted Transit Gateway Attachments with same VPC ID.",
        )
    options = {
        "DnsSupport": "enable",
        "SecurityGroupReferencingSupport": "enable",
        "Ipv6Support": "disable",
        "ApplianceModeSupport": "disable",
        **{k: v for k, v in (p.get("Options") or {}).items() if v is not None},
    }
    x = attach(
        call,
        p["TransitGatewayId"],
        "vpc",
        p["VpcId"],
        VpcId=p["VpcId"],
        VpcOwnerId=ACCOUNT,
        SubnetIds=list(p["SubnetIds"]),
        Options=options,
    )
    return {"TransitGatewayVpcAttachment": LINK.view(x)}


def vpc_link(x):
    out = LINK.view(x)
    return {**out, "SubnetIds": []} if out["State"] == "deleted" else out


@instead("ec2", "DescribeTransitGatewayVpcAttachments")
def describe_vpc_links(call):
    ids = call.params.get("TransitGatewayAttachmentIds")
    for i in ids or []:
        LINK.get(call, i)
    found = [vpc_link(x) for x in LINK.shelf(call).values() if x["kind"] == "vpc" and (not ids or x["id"] in ids)]
    part, more = page(call, [d for d in found if matches(d, call.params.get("Filters"))], "MaxResults")
    return {"TransitGatewayVpcAttachments": part, **more}


@instead("ec2", "ModifyTransitGatewayVpcAttachment")
def modify_vpc_link(call):
    p = call.params
    x = LINK.get(call, p["TransitGatewayAttachmentId"], alive=True)
    subnets = [s for s in x["data"]["SubnetIds"] if s not in (p.get("RemoveSubnetIds") or [])]
    x["data"]["SubnetIds"] = subnets + [s for s in p.get("AddSubnetIds") or [] if s not in subnets]
    x["data"]["Options"].update({k: v for k, v in (p.get("Options") or {}).items() if v is not None})
    out = {**LINK.view(x), "State": "modifying"}
    out.pop("Tags", None)
    return {"TransitGatewayVpcAttachment": out}


@instead("ec2", "DeleteTransitGatewayVpcAttachment")
def delete_vpc_link(call):
    x = unlink(call)
    out = LINK.view(x, tags=False)
    return {"TransitGatewayVpcAttachment": {k: v for k, v in out.items() if k not in ("SubnetIds", "Options")}}


def unlink(call, id_=None):
    x = LINK.drop(call, id_ or call.params["TransitGatewayAttachmentId"])
    for things in links(call):
        for (_, a), v in things.items():
            if a == x["id"]:
                v["gone"] = v["gone"] or now()
    return x


@instead("ec2", "DescribeTransitGatewayAttachments")
def describe_links(call):
    def view(x):
        table = table_of(call, x["id"])
        out = {
            **{
                k: v
                for k, v in LINK.view(x).items()
                if k in ("TransitGatewayAttachmentId", "TransitGatewayId", "State", "CreationTime", "Tags")
            },
            "TransitGatewayOwnerId": ACCOUNT,
            "ResourceOwnerId": ACCOUNT,
            "ResourceType": x["kind"],
            "ResourceId": x["resource"],
            "NatGatewaySupport": "disabled",
        }
        if table:
            fresh = since(links(call)[0][table, x["id"]]["born"]) < LINK.wait
            state = "associating" if fresh else "associated"
            out["Association"] = {"TransitGatewayRouteTableId": table, "State": state}
        return out

    return LINK.answer(call, "TransitGatewayAttachments", call.params.get("TransitGatewayAttachmentIds"), view)


# peering of two gateways, and Connect
@instead("ec2", "CreateTransitGatewayPeeringAttachment")
def create_gate_peering(call):
    """In one region each side has an attachment of its own. Between two regions both sides see the same one (that part is
    from the documentation)."""
    p = call.params
    sides = dict(
        RequesterTgwInfo={"TransitGatewayId": p["TransitGatewayId"], "OwnerId": ACCOUNT, "Region": call.region},
        AccepterTgwInfo={
            "TransitGatewayId": p["PeerTransitGatewayId"],
            "OwnerId": p["PeerAccountId"],
            "Region": p["PeerRegion"],
        },
        Options=p.get("Options") or None,
    )
    x = attach(call, p["TransitGatewayId"], "peering", p["PeerTransitGatewayId"], **sides)
    x["accepted"], other = False, {}
    if p["PeerRegion"] == call.region and p["PeerTransitGatewayId"] in GATE.shelf(call):
        y = attach(call, p["PeerTransitGatewayId"], "peering", p["TransitGatewayId"], **sides)
        y.update(accepted=False, tags=[], other=x)
        x["other"], x["source"] = y, True
        other = {"AccepterTransitGatewayAttachmentId": y["id"]}
    out = {**gate_peering(x), "State": "initiatingRequest", **other}
    out.pop("Status")
    return {"TransitGatewayPeeringAttachment": out}


def gate_peering(x):
    out = LINK.view(x)
    out.pop("TransitGatewayId")
    if out["State"] in ("pending", "available") and not x["accepted"]:
        out["State"] = "initiatingRequest" if out["State"] == "pending" else "pendingAcceptance"
    code = "pending-acceptance" if out["State"] == "pendingAcceptance" else out["State"]
    text = f"Pending Acceptance by {out['AccepterTgwInfo']['OwnerId']}" if "-" in code else code.capitalize()
    out["Status"] = {"Code": code, "Message": text}
    return out


@instead("ec2", "DescribeTransitGatewayPeeringAttachments")
def describe_gate_peerings(call):
    from ..shelves import SHELVES

    ids = call.params.get("TransitGatewayAttachmentIds")
    found = {}  # both sides see it, also in another region
    for (service, _, kind), things in list(SHELVES.items()):
        if service == "ec2" and kind == "thing tgw-attach":
            for x in things.values():
                if x["kind"] == "peering" and (
                    x in LINK.shelf(call).values() or x["data"]["AccepterTgwInfo"]["Region"] == call.region
                ):
                    found[x["id"]] = gate_peering(x)
    if ids and not set(ids) <= set(found):
        raise Refuse(LINK.missing[0], LINK.missing[1].format(next(i for i in ids if i not in found)))
    filters = call.params.get("Filters") or []
    gates = [set(f["Values"]) for f in filters if f["Name"] == "transit-gateway-id"]  # whose attachment it is
    rest = [f for f in filters if f["Name"] != "transit-gateway-id"]
    out = [d for i, d in found.items() if (not ids or i in ids) and matches(d, rest)]
    out = [d for d in out if all(whose(call, d["TransitGatewayAttachmentId"]) & g for g in gates)]
    return {"TransitGatewayPeeringAttachments": out}


def whose(call, id_):
    from ..things import everywhere

    d = everywhere(id_)["data"]
    if d["RequesterTgwInfo"]["Region"] != d["AccepterTgwInfo"]["Region"]:  # one attachment for both
        return {d[k]["TransitGatewayId"] for k in ("RequesterTgwInfo", "AccepterTgwInfo")}
    return {d["TransitGatewayId"]}


def find_peering(call):
    from ..things import everywhere

    x = everywhere(call.params["TransitGatewayAttachmentId"])
    if x is None or x.get("kind") != "peering":
        raise Refuse(LINK.missing[0], LINK.missing[1].format(call.params["TransitGatewayAttachmentId"]))
    return x


@instead("ec2", "AcceptTransitGatewayPeeringAttachment")
def accept_gate_peering(call):
    x = find_peering(call)
    if x.get("source"):  # the other side has an ID of its own, and only that one can be accepted
        raise Refuse("InvalidParameterValue", f"Cannot accept {x['id']} as the source of the peering request.")
    if x["gone"]:
        raise Refuse("IncorrectState", f"{x['id']} is in invalid state")
    for y in (x, x.get("other") or {}):
        y.update(accepted=True, born=now())
    out = gate_peering(x)
    for k in ("Tags", "Status"):
        del out[k]
    return {"TransitGatewayPeeringAttachment": {"Options": {"DynamicRouting": "disable"}, **out}}


@instead("ec2", "RejectTransitGatewayPeeringAttachment", "DeleteTransitGatewayPeeringAttachment")
def delete_gate_peering(call):
    x = find_peering(call)
    for y in (x, x.get("other") or {}):
        y["gone"] = now()
    out = gate_peering(x)
    for k in ("Tags", "Status"):
        del out[k]
    return {"TransitGatewayPeeringAttachment": {"Options": {"DynamicRouting": "disable"}, **out}}


@instead("ec2", "CreateTransitGatewayConnect")
def create_connect(call):
    p = call.params
    carrier = LINK.get(call, p["TransportTransitGatewayAttachmentId"], alive=True)
    x = attach(
        call,
        carrier["data"]["TransitGatewayId"],
        "connect",
        carrier["id"],
        TransportTransitGatewayAttachmentId=carrier["id"],
        Options={"Protocol": p["Options"]["Protocol"]},
    )
    return {"TransitGatewayConnect": LINK.view(x)}


@instead("ec2", "DescribeTransitGatewayConnects")
def describe_connects(call):
    ids = call.params.get("TransitGatewayAttachmentIds")
    found = [LINK.view(x) for x in LINK.shelf(call).values() if x["kind"] == "connect" and (not ids or x["id"] in ids)]
    return {"TransitGatewayConnects": [d for d in found if matches(d, call.params.get("Filters"))]}


@instead("ec2", "DeleteTransitGatewayConnect")
def delete_connect(call):
    return {"TransitGatewayConnect": LINK.view(unlink(call), tags=False)}


PEER = Kind(
    "tgw-connect-peer",
    "TransitGatewayConnectPeerId",
    ("InvalidTransitGatewayConnectPeerID.NotFound", "Transit Gateway Connect Peer {} was deleted or does not exist."),
    seen=3600,
)


@instead("ec2", "CreateTransitGatewayConnectPeer")
def create_connect_peer(call):
    p = call.params
    link = LINK.get(call, p["TransitGatewayAttachmentId"], alive=True)
    gate = GATE.get(call, link["data"]["TransitGatewayId"])["data"]["Options"]
    inside = [ipaddress.ip_network(b, strict=False) for b in p["InsideCidrBlocks"]]
    own = p.get("TransitGatewayAddress") or str(
        next(ipaddress.ip_network((gate.get("TransitGatewayCidrBlocks") or ["192.0.2.0/24"])[0]).hosts())
    )
    asn = int((p.get("BgpOptions") or {}).get("PeerAsn") or 64512)
    bgp = [
        {
            "TransitGatewayAsn": gate["AmazonSideAsn"],
            "PeerAsn": asn,
            "TransitGatewayAddress": str(inside[0][n]),
            "PeerAddress": str(inside[0][1]),
            "BgpStatus": "down",
        }
        for n in (2, 3)
    ]
    x = PEER.make(
        call,
        "transit-gateway-connect-peer",
        TransitGatewayAttachmentId=link["id"],
        CreationTime=now(),
        ConnectPeerConfiguration={
            "TransitGatewayAddress": own,
            "PeerAddress": p["PeerAddress"],
            "InsideCidrBlocks": list(p["InsideCidrBlocks"]),
            "Protocol": "gre",
            "BgpConfigurations": bgp,
        },
    )
    return {"TransitGatewayConnectPeer": PEER.view(x)}


@instead("ec2", "DescribeTransitGatewayConnectPeers")
def describe_connect_peers(call):
    return PEER.answer(call, "TransitGatewayConnectPeers", call.params.get("TransitGatewayConnectPeerIds"))


@instead("ec2", "DeleteTransitGatewayConnectPeer")
def delete_connect_peer(call):
    return {
        "TransitGatewayConnectPeer": PEER.view(PEER.drop(call, call.params["TransitGatewayConnectPeerId"]), tags=False)
    }


# --- route tables -----------------------------------------------------------------------------------------------------


@instead("ec2", "CreateTransitGatewayRouteTable")
def create_table(call):
    GATE.get(call, call.params["TransitGatewayId"], alive=True)
    return {"TransitGatewayRouteTable": TABLE.view(new_table(call, call.params["TransitGatewayId"]))}


@instead("ec2", "DescribeTransitGatewayRouteTables")
def describe_tables(call):
    return TABLE.answer(call, "TransitGatewayRouteTables", call.params.get("TransitGatewayRouteTableIds"))


@instead("ec2", "DeleteTransitGatewayRouteTable")
def delete_table(call):
    id_ = call.params["TransitGatewayRouteTableId"]
    TABLE.get(call, id_, alive=True)
    if any(t == id_ and state_of(v, "associated") != "gone" for (t, _), v in links(call)[0].items()):
        raise Refuse("IncorrectState", f"{id_} has associations.")  # words not checked
    return {"TransitGatewayRouteTable": TABLE.view(TABLE.drop(call, id_), tags=False)}


def state_of(v, ready):
    if v["gone"]:
        return "gone" if since(v["gone"]) > TABLE.wait else {"associated": "disassociating"}.get(ready, "gone")
    return ready if ready == "enabled" or since(v["born"]) > TABLE.wait else "associating"


def member(call, table, id_, state, own=True):
    x = LINK.shelf(call).get(id_, {})
    out = {
        "TransitGatewayAttachmentId": id_,
        "ResourceId": x.get("resource"),
        "ResourceType": x.get("kind"),
        "State": state,
    }
    return {"TransitGatewayRouteTableId": table, **out} if own else out


def join(operation, which, ready, field):
    @instead("ec2", operation)
    def change(call):
        p = call.params
        table, id_ = p["TransitGatewayRouteTableId"], p["TransitGatewayAttachmentId"]
        TABLE.get(call, table, alive=True)
        LINK.get(call, id_, alive=True)
        things = links(call)[which]
        if not which and table_of(call, id_):
            raise Refuse(
                "Resource.AlreadyAssociated",
                f"Transit Gateway Attachment {id_} is already associated to a route table.",
            )
        if which and (table, id_) in things and not things[table, id_]["gone"]:
            raise Refuse(
                "TransitGatewayRouteTablePropagation.Duplicate",
                f"Propagation to route table {table} from {id_} already exists.",
            )
        things[table, id_] = {"born": now(), "gone": None}
        return {field: member(call, table, id_, state_of(things[table, id_], ready))}


def leave(operation, which, word, field):
    @instead("ec2", operation)
    def change(call):
        p = call.params
        table, id_ = p["TransitGatewayRouteTableId"], p["TransitGatewayAttachmentId"]
        v = links(call)[which].get((table, id_))
        if v is None or v["gone"]:
            raise Refuse("InvalidAssociation.NotFound", f"{id_} does not belong to {table}.")  # words not checked
        v["gone"] = now()
        return {field: member(call, table, id_, word)}


def listing(operation, which, ready, field):
    @instead("ec2", operation)
    def answer(call):
        table = call.params["TransitGatewayRouteTableId"]
        TABLE.get(call, table)
        found = [
            member(call, table, a, state_of(v, ready), own=False)
            for (t, a), v in links(call)[which].items()
            if t == table and state_of(v, ready) != "gone"
        ]
        part, more = page(call, [d for d in found if matches(d, call.params.get("Filters"))], "MaxResults")
        return {field: part, **more}


join("AssociateTransitGatewayRouteTable", 0, "associated", "Association")
leave("DisassociateTransitGatewayRouteTable", 0, "disassociating", "Association")
listing("GetTransitGatewayRouteTableAssociations", 0, "associated", "Associations")
join("EnableTransitGatewayRouteTablePropagation", 1, "enabled", "Propagation")
leave("DisableTransitGatewayRouteTablePropagation", 1, "disabled", "Propagation")
listing("GetTransitGatewayRouteTablePropagations", 1, "enabled", "TransitGatewayRouteTablePropagations")


@instead("ec2", "GetTransitGatewayAttachmentPropagations")
def propagations_of(call):
    id_ = call.params["TransitGatewayAttachmentId"]
    found = [t for (t, a), v in links(call)[1].items() if a == id_ and not v["gone"]]
    return {
        "TransitGatewayAttachmentPropagations": [{"TransitGatewayRouteTableId": t, "State": "enabled"} for t in found]
    }


# --- routes -----------------------------------------------------------------------------------------------------------


def route(call, x):
    out = {"DestinationCidrBlock": x["to"], "Type": "static", "State": "blackhole" if x["hole"] else "active"}
    if not x["hole"]:
        link = LINK.shelf(call).get(x["link"], {})
        out["TransitGatewayAttachments"] = [
            {
                "TransitGatewayAttachmentId": x["link"],
                "ResourceId": link.get("resource"),
                "ResourceType": link.get("kind"),
            }
        ]
        if not link or link["gone"]:
            out["State"] = "blackhole"
    return out


@instead("ec2", "CreateTransitGatewayRoute", "ReplaceTransitGatewayRoute")
def create_route(call):
    p = call.params
    table, to = p["TransitGatewayRouteTableId"], p["DestinationCidrBlock"]
    TABLE.get(call, table, alive=True)
    hole = str(p.get("Blackhole", "")).lower() == "true"
    if not hole:
        LINK.get(call, p.get("TransitGatewayAttachmentId"), alive=True)
    routes = routes_of(call, table)
    if to in routes and call.operation == "CreateTransitGatewayRoute":
        raise Refuse("RouteAlreadyExists", f"Route already exists for CIDR block {to}.")
    routes[to] = {"to": to, "hole": hole, "link": p.get("TransitGatewayAttachmentId"), "born": now()}
    return {"Route": route(call, routes[to])}


@instead("ec2", "DeleteTransitGatewayRoute")
def delete_route(call):
    p = call.params
    x = routes_of(call, p["TransitGatewayRouteTableId"]).pop(p["DestinationCidrBlock"], None)
    if x is None:
        raise Refuse(
            "InvalidRoute.NotFound",
            f"Route {p['DestinationCidrBlock']} not found in Transit Gateway Route Table {p['TransitGatewayRouteTableId']}.",
        )
    return {"Route": {**route(call, x), "State": "deleted"}}


@instead("ec2", "SearchTransitGatewayRoutes")
def search_routes(call):
    table = call.params["TransitGatewayRouteTableId"]
    TABLE.get(call, table)
    found = [route(call, x) for x in routes_of(call, table).values() if since(x["born"]) > 1]
    for (t, a), v in links(call)[1].items():  # what the attached networks tell the table
        link = LINK.shelf(call).get(a)
        if t == table and not v["gone"] and link and link["kind"] == "vpc":
            for block in call.state().get_vpc(link["resource"]).get_cidr_block_association_set():
                if block["cidr_block"] not in {f["DestinationCidrBlock"] for f in found}:
                    x = {"to": block["cidr_block"], "hole": False, "link": a}
                    found.append({**route(call, x), "Type": "propagated"})
    for f in call.params.get("Filters") or []:
        name, wanted = f["Name"], f["Values"]
        net = lambda r: ipaddress.ip_network(r["DestinationCidrBlock"])
        test = {
            "route-search.exact-match": lambda r: r["DestinationCidrBlock"] in wanted,
            "route-search.subnet-of-match": lambda r: any(net(r).subnet_of(ipaddress.ip_network(w)) for w in wanted),
            "route-search.supernet-of-match": lambda r: any(
                net(r).supernet_of(ipaddress.ip_network(w)) for w in wanted
            ),
            "route-search.longest-prefix-match": lambda r: any(
                ipaddress.ip_address(w.split("/")[0]) in net(r) for w in wanted
            ),
            "type": lambda r: r["Type"] in wanted,
            "state": lambda r: r["State"] in wanted,
        }.get(name, lambda r: matches(r, [f]))
        found = [r for r in found if test(r)]
    return {"Routes": found, "AdditionalRoutesAvailable": False}


# --- lists of addresses, multicast and policies: from the documentation ------------------------------------------------


def reference(call, x):
    out = {
        "TransitGatewayRouteTableId": x["table"],
        "PrefixListId": x["list"],
        "PrefixListOwnerId": ACCOUNT,
        "State": "available",
        "Blackhole": x["hole"],
    }
    if x["link"]:
        out["TransitGatewayAttachment"] = {
            k: v for k, v in member(call, None, x["link"], "", own=False).items() if k != "State"
        }
    return out


@instead("ec2", "CreateTransitGatewayPrefixListReference", "ModifyTransitGatewayPrefixListReference")
def create_reference(call):
    p = call.params
    TABLE.get(call, p["TransitGatewayRouteTableId"], alive=True)
    if p["PrefixListId"] not in call.state().managed_prefix_lists:
        raise Refuse("InvalidPrefixListID.NotFound", f"The prefix list ({p['PrefixListId']}) does not exist.")
    x = {
        "table": p["TransitGatewayRouteTableId"],
        "list": p["PrefixListId"],
        "link": p.get("TransitGatewayAttachmentId"),
    }
    x["hole"] = str(p.get("Blackhole", "")).lower() == "true"
    shelf(call, "tgw lists")[x["table"], x["list"]] = x
    return {"TransitGatewayPrefixListReference": {**reference(call, x), "State": "pending"}}


@instead("ec2", "GetTransitGatewayPrefixListReferences")
def references(call):
    table = call.params["TransitGatewayRouteTableId"]
    found = [reference(call, x) for (t, _), x in shelf(call, "tgw lists").items() if t == table]
    return {"TransitGatewayPrefixListReferences": [d for d in found if matches(d, call.params.get("Filters"))]}


@instead("ec2", "DeleteTransitGatewayPrefixListReference")
def delete_reference(call):
    p = call.params
    x = shelf(call, "tgw lists").pop((p["TransitGatewayRouteTableId"], p["PrefixListId"]), None)
    if x is None:
        raise Refuse("InvalidPrefixListID.NotFound", f"The prefix list ({p['PrefixListId']}) does not exist.")
    return {"TransitGatewayPrefixListReference": {**reference(call, x), "State": "deleting"}}


DOMAIN = Kind(
    "tgw-mcast-domain",
    "TransitGatewayMulticastDomainId",
    (
        "InvalidTransitGatewayMulticastDomainId.NotFound",
        "Transit Gateway Multicast Domain {} was deleted or does not exist.",
    ),
)
POLICY = Kind(
    "tgw-ptb",
    "TransitGatewayPolicyTableId",
    ("InvalidTransitGatewayPolicyTableId.NotFound", "Transit Gateway Policy Table {} was deleted or does not exist."),
    seen=0,
)


@instead("ec2", "CreateTransitGatewayMulticastDomain")
def create_domain(call):
    p = call.params
    GATE.get(call, p["TransitGatewayId"], alive=True)
    options = {"Igmpv2Support": "disable", "StaticSourcesSupport": "disable", "AutoAcceptSharedAssociations": "disable"}
    x = DOMAIN.make(
        call,
        "transit-gateway-multicast-domain",
        TransitGatewayId=p["TransitGatewayId"],
        OwnerId=ACCOUNT,
        Options={**options, **(p.get("Options") or {})},
        CreationTime=now(),
    )
    x["data"]["TransitGatewayMulticastDomainArn"] = arn(call, "transit-gateway-multicast-domain/" + x["id"])
    return {"TransitGatewayMulticastDomain": DOMAIN.view(x)}


@instead("ec2", "DescribeTransitGatewayMulticastDomains")
def describe_domains(call):
    return DOMAIN.answer(call, "TransitGatewayMulticastDomains", call.params.get("TransitGatewayMulticastDomainIds"))


@instead("ec2", "DeleteTransitGatewayMulticastDomain")
def delete_domain(call):
    x = DOMAIN.drop(call, call.params["TransitGatewayMulticastDomainId"])
    return {"TransitGatewayMulticastDomain": DOMAIN.view(x, tags=False)}


def seats(call):
    return shelf(call, "tgw multicast " + call.params["TransitGatewayMulticastDomainId"])


@instead("ec2", "AssociateTransitGatewayMulticastDomain")
def join_domain(call):
    p = call.params
    link = LINK.get(call, p["TransitGatewayAttachmentId"], alive=True)
    for s in p["SubnetIds"]:
        seats(call)[link["id"], s] = {"born": now()}
    return {
        "Associations": {
            "TransitGatewayMulticastDomainId": p["TransitGatewayMulticastDomainId"],
            **{k: v for k, v in member(call, None, link["id"], "", own=False).items() if k != "State"},
            "ResourceOwnerId": ACCOUNT,
            "Subnets": [{"SubnetId": s, "State": "associating"} for s in p["SubnetIds"]],
        }
    }


@instead("ec2", "DisassociateTransitGatewayMulticastDomain")
def leave_domain(call):
    p = call.params
    for s in p["SubnetIds"]:
        seats(call).pop((p["TransitGatewayAttachmentId"], s), None)
    return {
        "Associations": {
            "TransitGatewayMulticastDomainId": p["TransitGatewayMulticastDomainId"],
            "TransitGatewayAttachmentId": p["TransitGatewayAttachmentId"],
            "ResourceId": LINK.get(call, p["TransitGatewayAttachmentId"])["resource"],
            "ResourceType": "vpc",
            "ResourceOwnerId": ACCOUNT,
            "Subnets": [{"SubnetId": s, "State": "disassociating"} for s in p["SubnetIds"]],
        }
    }


@instead("ec2", "GetTransitGatewayMulticastDomainAssociations")
def in_domain(call):
    found = []
    for (a, s), v in seats(call).items():
        about = {k: x for k, x in member(call, None, a, "", own=False).items() if k != "State"}
        state = "associated" if since(v["born"]) > DOMAIN.wait else "associating"
        found.append({**about, "ResourceOwnerId": ACCOUNT, "Subnet": {"SubnetId": s, "State": state}})
    return {"MulticastDomainAssociations": [d for d in found if matches(d, call.params.get("Filters"))]}


def group_rule(operation, field, key, add):
    @instead("ec2", operation)
    def change(call):
        p, groups = call.params, shelf(call, "tgw groups " + call.params["TransitGatewayMulticastDomainId"])
        for card in p["NetworkInterfaceIds"]:
            if add:
                groups[key, p["GroupIpAddress"], card] = True
            else:
                groups.pop((key, p["GroupIpAddress"], card), None)
        return {
            field: {
                "TransitGatewayMulticastDomainId": p["TransitGatewayMulticastDomainId"],
                f"{'R' if add else 'Der'}egistered{'NetworkInterfaceIds'}": p["NetworkInterfaceIds"],
                "GroupIpAddress": p["GroupIpAddress"],
            }
        }


group_rule("RegisterTransitGatewayMulticastGroupMembers", "RegisteredMulticastGroupMembers", "member", True)
group_rule("DeregisterTransitGatewayMulticastGroupMembers", "DeregisteredMulticastGroupMembers", "member", False)
group_rule("RegisterTransitGatewayMulticastGroupSources", "RegisteredMulticastGroupSources", "source", True)
group_rule("DeregisterTransitGatewayMulticastGroupSources", "DeregisteredMulticastGroupSources", "source", False)


@instead("ec2", "SearchTransitGatewayMulticastGroups")
def search_groups(call):
    groups, found = shelf(call, "tgw groups " + call.params["TransitGatewayMulticastDomainId"]), []
    for key, address, card in groups:
        own = call.state().enis.get(card)
        way = [x for x in LINK.shelf(call).values() if own and x["resource"] == own.subnet.vpc_id and not x["gone"]]
        found.append(
            {
                "TransitGatewayAttachmentId": way[0]["id"] if way else None,
                "GroupIpAddress": address,
                "NetworkInterfaceId": card,
                "SubnetId": own.subnet.id if own else None,
                "ResourceId": own.subnet.vpc_id if own else None,
                "ResourceType": "vpc",
                "ResourceOwnerId": ACCOUNT,
                "GroupMember": key == "member",
                "GroupSource": key == "source",
                f"{key.capitalize()}Type": "static",
            }
        )
    filters = [{**f, "Name": f["Name"].removeprefix("is-")} for f in call.params.get("Filters") or []]
    return {"MulticastGroups": [d for d in found if matches(d, filters)]}


@instead("ec2", "CreateTransitGatewayPolicyTable")
def create_policy_table(call):
    GATE.get(call, call.params["TransitGatewayId"], alive=True)
    x = POLICY.make(
        call, "transit-gateway-policy-table", TransitGatewayId=call.params["TransitGatewayId"], CreationTime=now()
    )
    return {"TransitGatewayPolicyTable": POLICY.view(x)}


@instead("ec2", "DescribeTransitGatewayPolicyTables")
def describe_policy_tables(call):
    return POLICY.answer(call, "TransitGatewayPolicyTables", call.params.get("TransitGatewayPolicyTableIds"))


@instead("ec2", "DeleteTransitGatewayPolicyTable")
def delete_policy_table(call):
    return {
        "TransitGatewayPolicyTable": POLICY.view(
            POLICY.drop(call, call.params["TransitGatewayPolicyTableId"]), tags=False
        )
    }


@instead("ec2", "AssociateTransitGatewayPolicyTable", "DisassociateTransitGatewayPolicyTable")
def policy_link(call):
    p, things = call.params, shelf(call, "tgw policies")
    key, add = (p["TransitGatewayPolicyTableId"], p["TransitGatewayAttachmentId"]), call.operation[0] == "A"
    if add:
        things[key] = {"born": now()}
    else:
        things.pop(key, None)
    about = member(call, None, key[1], "associating" if add else "disassociating", own=False)
    return {"Association": {"TransitGatewayPolicyTableId": key[0], **about}}


@instead("ec2", "GetTransitGatewayPolicyTableAssociations")
def policy_links(call):
    id_ = call.params["TransitGatewayPolicyTableId"]
    found = [
        {"TransitGatewayPolicyTableId": t, **member(call, None, a, "associated", own=False)}
        for t, a in shelf(call, "tgw policies")
        if t == id_
    ]
    return {"Associations": [d for d in found if matches(d, call.params.get("Filters"))]}


__all__ = ["Ready", "attach", "deepcopy", "unlink", "with_token"]
