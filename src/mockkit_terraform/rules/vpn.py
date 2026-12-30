"""VPN: gateways, lines to an office with two tunnels, and a way in for laptops (Client VPN)."""

import ipaddress
import random
import string

from ..layer import Refuse, backend, instead, now
from ..shelves import deepcopy, ec2_id, shelf, since
from ..things import Kind, matches
from .connections import attach, unlink

LATER = 3600  # seconds that a deleted one can still be seen
VGW = Kind("vgw", "VpnGatewayId", ("InvalidVpnGatewayID.NotFound", "The vpnGateway ID '{}' does not exist"), seen=LATER)
CGW = Kind(
    "cgw",
    "CustomerGatewayId",
    ("InvalidCustomerGatewayID.NotFound", "The customerGateway ID '{}' does not exist"),
    seen=LATER,
)
VPN = Kind(
    "vpn",
    "VpnConnectionId",
    ("InvalidVpnConnectionID.NotFound", "The vpnConnection ID '{}' does not exist"),
    seen=LATER,
)


# --- gateways ---------------------------------------------------------------------------------------------------------


def gateway(x):
    out = VGW.view(x)
    out["VpcAttachments"] = [
        {"VpcId": v, "State": link_state(a)} for v, a in x["links"].items() if link_state(a) != "forgotten"
    ]
    if out["State"] in ("deleting", "deleted"):
        out["State"] = "deleted"
        del out["Tags"]
    return out


def link_state(a):
    if a["gone"]:
        return "detached" if since(a["gone"]) > VGW.wait else "detaching"
    return "attached" if since(a["born"]) > VGW.wait else "attaching"


@instead("ec2", "CreateVpnGateway")
def create_gateway(call):
    p = call.params
    own = call.state().create_vpn_gateway(amazon_side_asn=p.get("AmazonSideAsn"))  # route tables look for it there
    x = VGW.make(
        call,
        "vpn-gateway",
        id=own.id,
        Type=p.get("Type") or "ipsec.1",
        AmazonSideAsn=int(p.get("AmazonSideAsn") or 64512),
        AvailabilityZone=p.get("AvailabilityZone") or None,
    )
    x["links"] = {}
    return {"VpnGateway": gateway(x)}


@instead("ec2", "DescribeVpnGateways")
def describe_gateways(call):
    return {"VpnGateways": VGW.all(call, call.params.get("VpnGatewayIds"), gateway)}


@instead("ec2", "AttachVpnGateway")
def attach_gateway(call):
    x, vpc = VGW.get(call, call.params["VpnGatewayId"], alive=True), call.params["VpcId"]
    call.state().get_vpc(vpc)
    if any(not a["gone"] and v != vpc for v, a in x["links"].items()):
        raise Refuse("VpnGatewayAttachmentLimitExceeded", f"The vpnGateway '{x['id']}' is already attached to a VPC.")
    if any(vpc in g["links"] and not g["links"][vpc]["gone"] for g in VGW.shelf(call).values() if g is not x):
        raise Refuse(
            "InvalidParameterValue", f"The VPC '{vpc}' already has a vpnGateway attached."
        )  # words not checked
    x["links"][vpc] = {"born": now(), "gone": None}
    return {"VpcAttachment": {"VpcId": vpc, "State": "attaching"}}


@instead("ec2", "DetachVpnGateway")
def detach_gateway(call):
    x = VGW.get(call, call.params["VpnGatewayId"], alive=True)
    a = x["links"].get(call.params["VpcId"])
    if a is None or a["gone"]:
        raise Refuse(
            "InvalidVpnGatewayAttachment.NotFound",
            f"The attachment with vpn gateway ID '{x['id']}' and vpc ID '{call.params['VpcId']}' does not exist",
        )
    a["gone"] = now()
    return {}


@instead("ec2", "DeleteVpnGateway")
def delete_gateway(call):
    x = VGW.get(call, call.params["VpnGatewayId"], alive=True)
    if any(not a["gone"] for a in x["links"].values()):
        raise Refuse("IncorrectState", f"The vpnGateway '{x['id']}' is still attached to a VPC.")  # words not checked
    VGW.drop(call, x["id"])
    call.state().vpn_gateways.pop(x["id"], None)
    return {}


def spreads(call):
    return shelf(call, "vgw routes")


@instead("ec2", "EnableVgwRoutePropagation")
def spread(call):
    p = call.params
    call.state().get_route_table(p["RouteTableId"])
    x = VGW.get(call, p["GatewayId"], alive=True)
    vpc = call.state().get_route_table(p["RouteTableId"]).vpc_id
    if vpc not in x["links"] or x["links"][vpc]["gone"]:
        raise Refuse(
            "Gateway.NotAttached",
            f"resource {p['GatewayId']} is not attached to network {vpc}",
        )
    spreads(call)[p["RouteTableId"], p["GatewayId"]] = True
    return {}


@instead("ec2", "DisableVgwRoutePropagation")
def spread_no_more(call):
    spreads(call).pop((call.params["RouteTableId"], call.params["GatewayId"]), None)
    return {}


@instead("ec2", "CreateCustomerGateway")
def create_office(call):
    p = call.params
    address = p.get("IpAddress") or p.get("PublicIp")
    asn = p.get("BgpAsn") or p.get("BgpAsnExtended") or 65000
    if not p.get("CertificateArn"):
        try:
            ipaddress.ip_address(address or "")
        except ValueError:
            raise Refuse("InvalidParameterValue", f"Invalid IP address: {address}") from None  # words not checked
    for x in CGW.shelf(call).values():  # the same one twice is one
        if not x["gone"] and (x["data"].get("IpAddress"), x["data"]["BgpAsn"]) == (address, str(asn)):
            return {"CustomerGateway": office(x)}
    x = CGW.make(
        call,
        "customer-gateway",
        Type=p.get("Type") or "ipsec.1",
        IpAddress=address,
        BgpAsn=str(asn),
        CertificateArn=p.get("CertificateArn"),
        DeviceName=p.get("DeviceName") or None,
    )
    return {"CustomerGateway": office(x)}


def office(x):
    out = CGW.view(x, tags=not x["gone"])
    out["State"] = "deleted" if x["gone"] else "available"
    return out


@instead("ec2", "DescribeCustomerGateways")
def describe_offices(call):
    return {"CustomerGateways": CGW.all(call, call.params.get("CustomerGatewayIds"), office)}


@instead("ec2", "DeleteCustomerGateway")
def delete_office(call):
    x = CGW.get(call, call.params["CustomerGatewayId"], alive=True)
    if any(v["data"]["CustomerGatewayId"] == x["id"] and not v["gone"] for v in VPN.shelf(call).values()):
        raise Refuse("IncorrectState", "The customer gateway is in use.")
    CGW.drop(call, x["id"])
    return {}


# --- lines ------------------------------------------------------------------------------------------------------------


def outside_address():
    return f"{random.choice((3, 13, 34, 52, 54))}.{random.randrange(16, 250)}.{random.randrange(1, 250)}.{random.randrange(1, 250)}"


def tunnel(asked):
    """What is not asked for, AWS chooses."""
    inside = asked.get("TunnelInsideCidr")
    inside = inside or f"169.254.{random.randrange(6, 250)}.{random.randrange(0, 63) * 4}/30"
    key = asked.get("PreSharedKey") or "".join(random.choices(string.ascii_letters + string.digits, k=32))
    logs = {"LogEnabled": False, "BgpLogEnabled": False}
    asked_logs = (asked.get("LogOptions") or {}).get("CloudWatchLogOptions") or {}
    for k, v in asked_logs.items():
        logs[k] = str(v).lower() == "true" if k.endswith("Enabled") else v
    out = {"OutsideIpAddress": outside_address(), "TunnelInsideCidr": inside, "PreSharedKey": key}
    numbers = (
        "Phase1LifetimeSeconds",
        "Phase2LifetimeSeconds",
        "RekeyMarginTimeSeconds",
        "RekeyFuzzPercentage",
        "ReplayWindowSize",
    )
    for k in (*numbers, "DpdTimeoutSeconds", "DpdTimeoutAction", "StartupAction", "TunnelInsideIpv6Cidr"):
        if asked.get(k) not in (None, ""):
            out[k] = int(asked[k]) if k in numbers or k == "DpdTimeoutSeconds" else asked[k]
    lists = (
        "Phase1EncryptionAlgorithms",
        "Phase2EncryptionAlgorithms",
        "Phase1IntegrityAlgorithms",
        "Phase2IntegrityAlgorithms",
        "Phase1DHGroupNumbers",
        "Phase2DHGroupNumbers",
        "IKEVersions",
    )
    for k in lists:
        if asked.get(k):
            out[k.replace("IKEVersions", "IkeVersions")] = deepcopy(asked[k])
    if asked.get("EnableTunnelLifecycleControl") is not None:
        out["EnableTunnelLifecycleControl"] = str(asked["EnableTunnelLifecycleControl"]).lower() == "true"
    return {**out, "LogOptions": {"CloudWatchLogOptions": logs}}


def side(name, outside, inside, asn):
    bgp = f"\n      <bgp>\n        <asn>{asn}</asn>\n        <hold_time>30</hold_time>\n      </bgp>" if asn else ""
    return f"""    <{name}>
      <tunnel_outside_address>
        <ip_address>{outside}</ip_address>
      </tunnel_outside_address>
      <tunnel_inside_address>
        <ip_address>{inside}</ip_address>
        <network_mask>255.255.255.252</network_mask>
        <network_cidr>30</network_cidr>
      </tunnel_inside_address>{bgp}
    </{name}>"""


def paper(call, x):
    """The file for the device in the office. Terraform reads addresses and keys from it."""
    d, far = x["data"], CGW.shelf(call).get(x["data"]["CustomerGatewayId"], {}).get("data", {})
    static, tunnels = d["Options"]["StaticRoutesOnly"], []
    aws = 64512
    if d.get("VpnGatewayId") in VGW.shelf(call):
        aws = VGW.shelf(call)[d["VpnGatewayId"]]["data"]["AmazonSideAsn"]
    for t in d["Options"]["TunnelOptions"]:
        net = ipaddress.ip_network(t["TunnelInsideCidr"], strict=False)
        tunnels.append(f"""  <ipsec_tunnel>
{side("customer_gateway", far.get("IpAddress", ""), net[2], None if static else far.get("BgpAsn"))}
{side("vpn_gateway", t["OutsideIpAddress"], net[1], None if static else aws)}
    <ike>
      <authentication_protocol>sha1</authentication_protocol>
      <encryption_protocol>aes-128-cbc</encryption_protocol>
      <lifetime>28800</lifetime>
      <perfect_forward_secrecy>group2</perfect_forward_secrecy>
      <mode>main</mode>
      <pre_shared_key>{t["PreSharedKey"]}</pre_shared_key>
    </ike>
    <ipsec>
      <protocol>esp</protocol>
      <authentication_protocol>hmac-sha1-96</authentication_protocol>
      <encryption_protocol>aes-128-cbc</encryption_protocol>
      <lifetime>3600</lifetime>
      <perfect_forward_secrecy>group2</perfect_forward_secrecy>
      <mode>tunnel</mode>
      <clear_df_bit>true</clear_df_bit>
      <fragmentation_before_encryption>true</fragmentation_before_encryption>
      <tcp_mss_adjustment>1379</tcp_mss_adjustment>
      <dead_peer_detection>
        <interval>10</interval>
        <retries>3</retries>
      </dead_peer_detection>
    </ipsec>
  </ipsec_tunnel>""")
    more = "\n  <vpn_connection_attributes>NoBGPVPNConnection</vpn_connection_attributes>" if static else ""
    return (
        f"""<?xml version="1.0" encoding="UTF-8"?>
<vpn_connection id="{x["id"]}">
  <customer_gateway_id>{d["CustomerGatewayId"]}</customer_gateway_id>
  <vpn_gateway_id>{d.get("VpnGatewayId") or ""}</vpn_gateway_id>
  <vpn_connection_type>{d["Type"]}</vpn_connection_type>{more}
"""
        + "\n".join(tunnels)
        + "\n</vpn_connection>\n"
    )


@instead("ec2", "CreateVpnConnection")
def create_line(call):
    p, asked = call.params, call.params.get("Options") or {}
    CGW.get(call, p["CustomerGatewayId"], alive=True)
    if p.get("VpnGatewayId"):
        VGW.get(call, p["VpnGatewayId"], alive=True)
    yes = lambda k: str(asked.get(k, "")).lower() == "true"
    wanted = (list(asked.get("TunnelOptions") or []) + [{}, {}])[:2]
    options = {
        "EnableAcceleration": yes("EnableAcceleration"),
        "StaticRoutesOnly": yes("StaticRoutesOnly"),
        "LocalIpv4NetworkCidr": asked.get("LocalIpv4NetworkCidr") or "0.0.0.0/0",
        "RemoteIpv4NetworkCidr": asked.get("RemoteIpv4NetworkCidr") or "0.0.0.0/0",
        "TunnelInsideIpVersion": asked.get("TunnelInsideIpVersion") or "ipv4",
        "OutsideIpAddressType": asked.get("OutsideIpAddressType") or "PublicIpv4",
        "TunnelBandwidth": asked.get("TunnelBandwidth") or "standard",
        "TunnelOptions": [tunnel(t) for t in wanted],
    }
    x = VPN.make(
        call,
        "vpn-connection",
        Type=p.get("Type") or "ipsec.1",
        Category="VPN",
        CustomerGatewayId=p["CustomerGatewayId"],
        VpnGatewayId=p.get("VpnGatewayId"),
        TransitGatewayId=p.get("TransitGatewayId"),
        GatewayAssociationState="associated",
        Options=options,
    )
    x["routes"] = {}
    if p.get("TransitGatewayId"):
        x["link"] = attach(call, p["TransitGatewayId"], "vpn", x["id"])["id"]
    out = line(call, x)
    for k in ("Type", "VgwTelemetry"):
        out.pop(k, None)
    return {"VpnConnection": out}


def line(call, x):
    out = VPN.view(x)
    out["Routes"] = [{"DestinationCidrBlock": r, "State": s} for r, s in x["routes"].items()]
    if x["gone"]:
        if out["State"] == "deleted":
            out["Options"] = {k: out["Options"][k] for k in ("EnableAcceleration", "StaticRoutesOnly")}
            out.pop("Tags")
            return out
    count = sum(s == "available" for s in x["routes"].values())
    changed = x["born"].replace(microsecond=0)
    out["VgwTelemetry"] = [
        {
            "AcceptedRouteCount": count,
            "LastStatusChange": changed,
            "OutsideIpAddress": t["OutsideIpAddress"],
            "Status": "DOWN",
            "StatusMessage": "IPSEC IS DOWN" if out.get("TransitGatewayId") else "",
        }
        for t in x["data"]["Options"]["TunnelOptions"]
    ]
    out["CustomerGatewayConfiguration"] = paper(call, x)
    return out


@instead("ec2", "DescribeVpnConnections")
def describe_lines(call):
    ids, filters = call.params.get("VpnConnectionIds"), []
    for f in call.params.get("Filters") or []:  # route.destination-cidr-block, option.static-routes-only
        filters.append(
            {
                "Name": f["Name"].split(".")[-1] if f["Name"].startswith(("route.", "option.")) else f["Name"],
                "Values": f["Values"],
            }
        )
    for i in ids or []:
        VPN.get(call, i)
    found = [line(call, x) for x in VPN.shelf(call).values() if not ids or x["id"] in ids]
    return {"VpnConnections": [d for d in found if matches(d, filters)]}


@instead("ec2", "DeleteVpnConnection")
def delete_line(call):
    x = VPN.drop(call, call.params["VpnConnectionId"])
    if x.get("link"):
        unlink(call, x["link"])
    return {}


@instead("ec2", "CreateVpnConnectionRoute")
def create_line_route(call):
    x = VPN.get(call, call.params["VpnConnectionId"], alive=True)
    if not x["data"]["Options"]["StaticRoutesOnly"]:
        raise Refuse("InvalidRequest", "Static routes are not allowed for this connection.")  # words not checked
    x["routes"][call.params["DestinationCidrBlock"]] = "available"
    return {}


@instead("ec2", "DeleteVpnConnectionRoute")
def delete_line_route(call):
    x = VPN.get(call, call.params["VpnConnectionId"], alive=True)
    if call.params["DestinationCidrBlock"] in x["routes"]:
        x["routes"][call.params["DestinationCidrBlock"]] = "deleted"
    return {}


# from the documentation
@instead("ec2", "ModifyVpnConnection", "ModifyVpnConnectionOptions")
def modify_line(call):
    p = call.params
    x = VPN.get(call, p["VpnConnectionId"], alive=True)
    for k in ("CustomerGatewayId", "VpnGatewayId", "TransitGatewayId"):
        if p.get(k):
            x["data"][k] = p[k]
            if k != "CustomerGatewayId":
                x["data"]["TransitGatewayId" if k[0] == "V" else "VpnGatewayId"] = None
    for k in ("LocalIpv4NetworkCidr", "RemoteIpv4NetworkCidr", "LocalIpv6NetworkCidr", "RemoteIpv6NetworkCidr"):
        if p.get(k):
            x["data"]["Options"][k] = p[k]
    x["born"] = now()
    return {"VpnConnection": {**line(call, x), "State": "modifying"}}


@instead("ec2", "ModifyVpnTunnelOptions")
def modify_tunnel(call):
    p = call.params
    x = VPN.get(call, p["VpnConnectionId"], alive=True)
    for t in x["data"]["Options"]["TunnelOptions"]:
        if t["OutsideIpAddress"] == p["VpnTunnelOutsideIpAddress"]:
            old = dict(t)
            t.update(tunnel({**old, **{k: v for k, v in (p.get("TunnelOptions") or {}).items() if v is not None}}))
            t["OutsideIpAddress"] = old["OutsideIpAddress"]
    x["born"] = now()
    return {"VpnConnection": {**line(call, x), "State": "modifying"}}


# --- Client VPN -------------------------------------------------------------------------------------------------------

DOOR = Kind(
    "cvpn-endpoint",
    "ClientVpnEndpointId",
    ("InvalidClientVpnEndpointId.NotFound", "Endpoint {} does not exist"),
    state=None,
    wait=0,
    seen=0,
)


def door(x):
    out = DOOR.view(x)
    nets = [n for n in x["nets"].values() if not n["gone"]]
    out["Status"] = {"Code": "available" if nets else "pending-associate"}
    if nets:
        out["AssociatedTargetNetworks"] = [{"NetworkId": n["subnet"], "NetworkType": "vpc"} for n in nets]
    return out


def switch(asked, **defaults):
    """Settings that can be on or off, with what AWS adds."""
    out = {**defaults}
    for k, v in (asked or {}).items():
        out[k] = str(v).lower() == "true" if isinstance(defaults.get(k), bool) else v
    return out


def settings(call, p, old=None):
    old = old or {}
    known = backend("acm", call.region)._certificates
    if p.get("ServerCertificateArn") and p["ServerCertificateArn"] not in known:
        raise Refuse(
            "InvalidParameterValue", f"Certificate {p['ServerCertificateArn']} does not exist"
        )  # words not checked
    connect = switch(p.get("ClientConnectOptions"), Enabled=False)
    out = {
        "Description": p.get("Description"),
        "SplitTunnel": str(p.get("SplitTunnel", "false")).lower() == "true",
        "VpnPort": int(p.get("VpnPort") or 443),
        "ServerCertificateArn": p.get("ServerCertificateArn"),
        "DnsServers": p.get("DnsServers")
        if isinstance(p.get("DnsServers"), list)
        else (p.get("DnsServers") or {}).get("CustomDnsServers"),
        "ConnectionLogOptions": switch(
            p.get("ConnectionLogOptions"), Enabled=False, IncludeAuthorizationPolicyContext=False
        ),
        "SecurityGroupIds": p.get("SecurityGroupIds") or [],
        "VpcId": p.get("VpcId") or "",
        "ClientConnectOptions": {**connect, "Status": {"Code": "applying"}},
        "SessionTimeoutHours": int(p.get("SessionTimeoutHours") or 24),
        "ClientLoginBannerOptions": switch(p.get("ClientLoginBannerOptions"), Enabled=False),
        "ClientRouteEnforcementOptions": switch(p.get("ClientRouteEnforcementOptions"), Enforced=False),
        "DisconnectOnSessionTimeout": str(p.get("DisconnectOnSessionTimeout", "true")).lower() == "true",
    }
    if p.get("SelfServicePortal") == "enabled":
        out["SelfServicePortalUrl"] = "https://self-service.clientvpn.amazonaws.com/endpoints/"
    return {**old, **{k: v for k, v in out.items() if not old or k in p}}


@instead("ec2", "CreateClientVpnEndpoint")
def create_door(call):
    p = call.params
    how = []
    for a in p["AuthenticationOptions"]:
        one = {"Type": a["Type"]}
        if a.get("MutualAuthentication"):
            one["MutualAuthentication"] = {
                "ClientRootCertificateChain": a["MutualAuthentication"]["ClientRootCertificateChainArn"]
            }
        if a.get("ActiveDirectory"):
            one["ActiveDirectory"] = deepcopy(a["ActiveDirectory"])
        if a.get("FederatedAuthentication"):
            f = a["FederatedAuthentication"]
            one["FederatedAuthentication"] = {
                "SamlProviderArn": f.get("SAMLProviderArn"),
                "SelfServiceSamlProviderArn": f.get("SelfServiceSAMLProviderArn"),
            }
        how.append(one)
    id_ = ec2_id("cvpn-endpoint")
    end = f"prod.clientvpn.{call.region}.amazonaws.com"
    x = DOOR.make(
        call,
        "client-vpn-endpoint",
        id=id_,
        CreationTime=now().strftime("%Y-%m-%dT%H:%M:%S"),
        DnsName=f"*.{id_}.{end}",
        ClientCidrBlock=p.get("ClientCidrBlock"),
        VpnProtocol="openvpn",
        TransportProtocol=p.get("TransportProtocol") or "udp",
        AuthenticationOptions=how,
        EndpointIpAddressType=p.get("EndpointIpAddressType") or "ipv4",
        TrafficIpAddressType=p.get("TrafficIpAddressType") or "ipv4",
        **settings(call, p),
    )
    if "SelfServicePortalUrl" in x["data"]:
        x["data"]["SelfServicePortalUrl"] += id_
    x.update(nets={}, rules={}, ways={})
    return {"ClientVpnEndpointId": id_, "Status": {"Code": "pending-associate"}, "DnsName": f"{id_}.{end}"}


@instead("ec2", "DescribeClientVpnEndpoints")
def describe_doors(call):
    return DOOR.answer(call, "ClientVpnEndpoints", call.params.get("ClientVpnEndpointIds"), door)


@instead("ec2", "ModifyClientVpnEndpoint")
def modify_door(call):
    x = DOOR.get(call, call.params["ClientVpnEndpointId"])
    x["data"] = settings(call, call.params, x["data"])
    return {"Return": True}


@instead("ec2", "DeleteClientVpnEndpoint")
def delete_door(call):
    x = DOOR.get(call, call.params["ClientVpnEndpointId"])
    if any(not n["gone"] for n in x["nets"].values()):
        raise Refuse("InvalidOperation", "Endpoint has associated target networks")  # words not checked
    del DOOR.shelf(call)[x["id"]]
    return {"Status": {"Code": "deleting"}}


def phase(v, start, ready, going):
    if v["gone"]:
        return going if since(v["gone"]) <= VGW.wait else None
    return ready if since(v["born"]) > VGW.wait else start


@instead("ec2", "AuthorizeClientVpnIngress")
def let_in(call):
    p = call.params
    x = DOOR.get(call, p["ClientVpnEndpointId"])
    key = (p["TargetNetworkCidr"], p.get("AccessGroupId") or "")
    if key in x["rules"] and not x["rules"][key]["gone"]:
        raise Refuse(
            "InvalidClientVpnDuplicateAuthorizationRule", "Authorization rule already exists"
        )  # words not checked
    x["rules"][key] = {"born": now(), "gone": None, "about": p.get("Description")}
    return {"Status": {"Code": "authorizing"}}


@instead("ec2", "RevokeClientVpnIngress")
def keep_out(call):
    p = call.params
    x = DOOR.get(call, p["ClientVpnEndpointId"])
    rule = x["rules"].get((p["TargetNetworkCidr"], p.get("AccessGroupId") or ""))
    if rule is None or rule["gone"]:
        raise Refuse("InvalidClientVpnEndpointAuthorizationRuleNotFound", "Authorization rule does not exist")
    rule["gone"] = now()
    return {"Status": {"Code": "revoking"}}


@instead("ec2", "DescribeClientVpnAuthorizationRules")
def rules_of_door(call):
    x, found = DOOR.get(call, call.params["ClientVpnEndpointId"]), []
    for (cidr, group), v in x["rules"].items():
        word = phase(v, "authorizing", "active", "revoking")
        if word:
            out = {"ClientVpnEndpointId": x["id"], "GroupId": group, "AccessAll": not group, "DestinationCidr": cidr}
            found.append({**out, **({"Description": v["about"]} if v["about"] else {}), "Status": {"Code": word}})
    return {"AuthorizationRules": [d for d in found if matches(d, call.params.get("Filters"))]}


# from the documentation
@instead("ec2", "AssociateClientVpnTargetNetwork")
def open_to(call):
    p = call.params
    x, subnet = DOOR.get(call, p["ClientVpnEndpointId"]), call.state().get_subnet(p["SubnetId"])
    if any(n["subnet"] == subnet.id and not n["gone"] for n in x["nets"].values()):
        raise Refuse("InvalidClientVpnDuplicateAssociationException", "Subnet is already associated")
    id_ = ec2_id("cvpn-assoc")
    x["nets"][id_] = {"born": now(), "gone": None, "subnet": subnet.id, "vpc": subnet.vpc_id}
    x["data"]["VpcId"] = subnet.vpc_id
    if not x["data"]["SecurityGroupIds"]:
        x["data"]["SecurityGroupIds"] = [call.state().get_default_security_group(subnet.vpc_id).id]
    cidr = call.state().get_vpc(subnet.vpc_id).cidr_block
    x["ways"][cidr, subnet.id] = {"born": now(), "gone": None, "origin": "associate", "about": "Default Route"}
    return {"AssociationId": id_, "Status": {"Code": "associating"}}


@instead("ec2", "DisassociateClientVpnTargetNetwork")
def close_to(call):
    x = DOOR.get(call, call.params["ClientVpnEndpointId"])
    n = x["nets"].get(call.params["AssociationId"])
    if n is None or n["gone"]:
        raise Refuse(
            "InvalidClientVpnAssociationId.NotFound", f"Association {call.params['AssociationId']} does not exist"
        )
    n["gone"] = now()
    for (_, subnet), w in x["ways"].items():
        if subnet == n["subnet"]:
            w["gone"] = w["gone"] or now()
    return {"AssociationId": call.params["AssociationId"], "Status": {"Code": "disassociating"}}


@instead("ec2", "DescribeClientVpnTargetNetworks")
def nets_of_door(call):
    x, ids, found = DOOR.get(call, call.params["ClientVpnEndpointId"]), call.params.get("AssociationIds"), []
    for id_, n in x["nets"].items():
        word = phase(n, "associating", "associated", "disassociating")
        if word and (not ids or id_ in ids):
            out = {
                "AssociationId": id_,
                "VpcId": n["vpc"],
                "TargetNetworkId": n["subnet"],
                "ClientVpnEndpointId": x["id"],
            }
            found.append({**out, "Status": {"Code": word}, "SecurityGroups": x["data"]["SecurityGroupIds"]})
    if ids and not found:
        raise Refuse("InvalidClientVpnAssociationId.NotFound", f"Association {ids[0]} does not exist")
    return {"ClientVpnTargetNetworks": [d for d in found if matches(d, call.params.get("Filters"))]}


@instead("ec2", "ApplySecurityGroupsToClientVpnTargetNetwork")
def groups_of_door(call):
    x = DOOR.get(call, call.params["ClientVpnEndpointId"])
    x["data"]["SecurityGroupIds"] = list(call.params["SecurityGroupIds"])
    return {"SecurityGroupIds": x["data"]["SecurityGroupIds"]}


@instead("ec2", "CreateClientVpnRoute")
def way(call):
    p = call.params
    x, key = DOOR.get(call, p["ClientVpnEndpointId"]), (p["DestinationCidrBlock"], p["TargetVpcSubnetId"])
    if key in x["ways"] and not x["ways"][key]["gone"]:
        raise Refuse("InvalidClientVpnDuplicateRoute", "Route already exists")  # words not checked
    x["ways"][key] = {"born": now(), "gone": None, "origin": "add-route", "about": p.get("Description")}
    return {"Status": {"Code": "creating"}}


@instead("ec2", "DeleteClientVpnRoute")
def no_way(call):
    p = call.params
    x = DOOR.get(call, p["ClientVpnEndpointId"])
    w = x["ways"].get((p["DestinationCidrBlock"], p.get("TargetVpcSubnetId")))
    if w is None or w["gone"]:
        raise Refuse("InvalidClientVpnRouteNotFound", "Route does not exist")
    w["gone"] = now()
    return {"Status": {"Code": "deleting"}}


@instead("ec2", "DescribeClientVpnRoutes")
def ways(call):
    x, found = DOOR.get(call, call.params["ClientVpnEndpointId"]), []
    for (cidr, subnet), w in x["ways"].items():
        word = phase(w, "creating", "active", "deleting")
        if word:
            out = {"ClientVpnEndpointId": x["id"], "DestinationCidr": cidr, "TargetSubnet": subnet, "Type": "Nat"}
            found.append(
                {
                    **out,
                    "Origin": w["origin"],
                    "Status": {"Code": word},
                    **({"Description": w["about"]} if w["about"] else {}),
                }
            )
    return {"Routes": [d for d in found if matches(d, call.params.get("Filters"))]}


@instead("ec2", "DescribeClientVpnConnections")
def nobody(call):
    DOOR.get(call, call.params["ClientVpnEndpointId"])
    return {"Connections": []}


@instead("ec2", "ExportClientVpnClientConfiguration")
def for_laptops(call):
    x = DOOR.get(call, call.params["ClientVpnEndpointId"])
    d = x["data"]
    text = f"client\ndev tun\nproto {d['TransportProtocol']}\nremote {d['DnsName'][2:]} {d['VpnPort']}\nremote-random-hostname\nresolv-retry infinite\nnobind\nremote-cert-tls server\ncipher AES-256-GCM\nverb 3\n"
    return {"ClientConfiguration": text}
