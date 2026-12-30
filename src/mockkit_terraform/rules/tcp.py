"""Load balancers for TCP (network) and for firewalls (gateway), and PrivateLink: a service that other networks may use."""

import secrets

from ..layer import ACCOUNT, Refuse, after, backend, before, instead
from ..shelves import deepcopy, ec2_id, shelf
from ..things import Kind, everywhere, matches, with_token
from .servers import ENDED, KEPT

ZONES = {  # the DNS zones of network load balancers, from the documentation of AWS
    "us-east-1": "Z26RNL4JYFTOTI",
    "us-east-2": "ZLMOA37VPKANP",
    "us-west-1": "Z24FKFUX50B4VW",
    "us-west-2": "Z18D5FSROUN65G",
    "eu-west-1": "Z2IFOLAFXWLO4F",
    "eu-central-1": "Z3F0SRJ5LGBH90",
}
SHORT = {"network": "net", "gateway": "gwy"}
BALANCER = {
    "network": {
        "access_logs.s3.enabled": "false",
        "access_logs.s3.bucket": "",
        "access_logs.s3.prefix": "",
        "load_balancing.cross_zone.enabled": "false",
        "deletion_protection.enabled": "false",
        "secondary_ips.auto_assigned.per_subnet": "0",
        "dns_record.client_routing_policy": "any_availability_zone",
        "zonal_shift.config.enabled": "false",
    },
    "gateway": {"load_balancing.cross_zone.enabled": "false", "deletion_protection.enabled": "false"},
}
HEALTH = {
    "target_group_health.unhealthy_state_routing.minimum_healthy_targets.percentage": "off",
    "target_group_health.unhealthy_state_routing.minimum_healthy_targets.count": "1",
    "target_group_health.dns_failover.minimum_healthy_targets.percentage": "off",
    "target_group_health.dns_failover.minimum_healthy_targets.count": "1",
}
TCP = {
    "proxy_protocol_v2.enabled": "false",
    "deregistration_delay.timeout_seconds": "300",
    "deregistration_delay.connection_termination.enabled": "false",
    "stickiness.enabled": "false",
    "stickiness.type": "source_ip",
    "target_health_state.unhealthy.connection_termination.enabled": "true",
    "target_health_state.unhealthy.draining_interval_seconds": "0",
    "load_balancing.cross_zone.enabled": "use_load_balancer_configuration",
    **HEALTH,
}
GENEVE = {
    "deregistration_delay.timeout_seconds": "300",
    "stickiness.enabled": "false",
    "stickiness.type": "source_ip_dest_ip_proto",
    "target_failover.on_deregistration": "no_rebalance",
    "target_failover.on_unhealthy": "no_rebalance",
    "load_balancing.cross_zone.enabled": "use_load_balancer_configuration",
}


@after("elbv2", "CreateLoadBalancer")
def own_address(call):
    """moto names all of them like load balancers for HTTP."""
    kind = call.params.get("Type") or "application"
    if kind not in SHORT:
        return
    b, all_ = call.answer["LoadBalancers"][0], call.state().load_balancers
    own, id_ = all_.pop(b["LoadBalancerArn"]), secrets.token_hex(8)
    tags = call.state().tagging_service
    old = tags.list_tags_for_resource(own.arn)["Tags"]
    own.arn = own.arn.rsplit("loadbalancer/", 1)[0] + f"loadbalancer/{SHORT[kind]}/{own.name}/{id_}"
    own.dns_name = f"{own.name}-{id_}.elb.{call.region}.amazonaws.com"
    all_[own.arn] = own
    tags.tag_resource(own.arn, old)
    shelf(call, "tcp")[own.arn] = {"type": kind, "groups": bool(call.params.get("SecurityGroups"))}
    b.update(LoadBalancerArn=own.arn)
    balancers(call)


@after("elbv2", "DescribeLoadBalancers")
def balancers(call):
    for b in call.answer["LoadBalancers"]:
        x = shelf(call, "tcp").get(b["LoadBalancerArn"])
        if x is None:
            continue
        own = call.state().load_balancers[b["LoadBalancerArn"]]
        b.update(DNSName=own.dns_name, EnablePrefixForIpv6SourceNat="off", Type=x["type"])
        b["CanonicalHostedZoneId"] = ZONES.get(call.region, b["CanonicalHostedZoneId"])
        if not x["groups"]:
            b.pop("SecurityGroups", None)
        if x["type"] == "gateway":
            for k in ("DNSName", "CanonicalHostedZoneId", "Scheme", "EnablePrefixForIpv6SourceNat"):
                b.pop(k, None)


@before("elbv2", "DeleteLoadBalancer")
def balancer_ends(call):
    """servers.py keeps the public card of a balancer for HTTP for a while. These have none."""
    arn = call.params["LoadBalancerArn"]
    if shelf(call, "tcp").pop(arn, None) and ENDED:
        ENDED.pop()


def filled(call, key, defaults):
    KEPT.setdefault(key, {}).update({a["Key"]: a.get("Value", "") for a in call.params.get("Attributes") or []})
    call.answer["Attributes"] = [{"Key": k, "Value": v} for k, v in {**defaults, **KEPT[key]}.items()]


@after("elbv2", "DescribeLoadBalancerAttributes", "ModifyLoadBalancerAttributes")
def balancer_attributes(call):
    x = shelf(call, "tcp").get(call.params["LoadBalancerArn"])
    if x:
        filled(call, call.params["LoadBalancerArn"], BALANCER[x["type"]])


@after("elbv2", "DescribeTargetGroupAttributes", "ModifyTargetGroupAttributes")
def target_attributes(call):
    tg = call.state().target_groups.get(call.params["TargetGroupArn"])
    if tg is not None and tg.protocol in ("TCP", "UDP", "TCP_UDP", "TLS", "GENEVE"):
        kind = GENEVE if tg.protocol == "GENEVE" else {**TCP, "preserve_client_ip.enabled": keeps_address(tg)}
        filled(call, tg.arn, kind)


def keeps_address(tg):
    """Whether a target sees who asks: servers do, addresses do with UDP only."""
    return "false" if tg.target_type == "ip" and tg.protocol in ("TCP", "TLS") else "true"


@after("elbv2", "CreateTargetGroup", "DescribeTargetGroups")
def target_groups(call):
    for t in call.answer["TargetGroups"]:
        if t.get("Protocol") not in ("TCP", "UDP", "TCP_UDP", "TLS", "GENEVE"):
            continue
        for k in ("ProtocolVersion", "Matcher"):
            t.pop(k, None)
        if not t.get("HealthCheckPath") or t.get("HealthCheckProtocol") not in ("HTTP", "HTTPS"):
            t.pop("HealthCheckPath", None)
        t.setdefault("HealthCheckPort", "traffic-port")
        if call.operation == "CreateTargetGroup" and "HealthCheckTimeoutSeconds" not in call.params:
            t["HealthCheckTimeoutSeconds"] = 10
            call.state().target_groups[t["TargetGroupArn"]].healthcheck_timeout_seconds = 10
        if call.operation == "CreateTargetGroup":
            t.pop("LoadBalancerArns", None)


@after("elbv2", "CreateListener", "DescribeListeners", "ModifyListener")
def listeners(call):
    """Without weights: all of the traffic goes to one group."""
    for l in call.answer["Listeners"]:
        if "listener/app/" in l["ListenerArn"]:
            continue
        for a in l["DefaultActions"]:
            for g in (a.get("ForwardConfig") or {}).get("TargetGroups") or []:
                g.pop("Weight", None)
        if "listener/gwy/" in l["ListenerArn"]:
            l.pop("Port", None)
            l.pop("Protocol", None)


@after("elbv2", "DescribeListenerAttributes", "ModifyListenerAttributes")
def listener_attributes(call):
    if "listener/net/" in call.params["ListenerArn"] or "listener/gwy/" in call.params["ListenerArn"]:
        filled(call, call.params["ListenerArn"], {"tcp.idle_timeout.seconds": "350"})


# --- PrivateLink: the side that offers a service ----------------------------------------------------------------------

SERVICE = Kind(
    "vpce-svc",
    "ServiceId",
    ("InvalidVpcEndpointServiceId.NotFound", "The VpcEndpointService Id '{}' does not exist"),
    state=None,
    wait=0,
    seen=0,
)


def balancers_of(call, arns):
    """They must exist; the service works in their zones."""
    all_, out = backend("elbv2", call.region).load_balancers, []
    for a in arns:
        if a not in all_:
            raise Refuse("InvalidParameter", f"Unable to find load balancer {a}")  # words not checked
        out.append(all_[a])
    return out


def service(call, x, one=True):
    d, ec2 = x["data"], call.state()
    subnets = []
    for b in balancers_of(call, d["NetworkLoadBalancerArns"] + d["GatewayLoadBalancerArns"]):
        subnets += [s if hasattr(s, "availability_zone") else ec2.get_subnet(s) for s in b.subnets]
    zones = sorted({s.availability_zone for s in subnets})
    ids = {z.name: z.zone_id for z in ec2.describe_availability_zones()}
    out = SERVICE.view(x)
    out.update(
        ServiceType=[{"ServiceType": "GatewayLoadBalancer" if d["GatewayLoadBalancerArns"] else "Interface"}],
        AvailabilityZones=zones,
        AvailabilityZoneIds=[ids[z] for z in zones],
        ServiceState="Available",
        ManagesVpcEndpoints=False,
        RemoteAccessEnabled=False,
        BaseEndpointDnsNames=[f"{x['id']}.{call.region}.vpce.amazonaws.com"],
        SupportedRegions=[{"Region": r, "ServiceState": "Available"} for r in d["SupportedRegions"]],
        PrivateDnsNameConfiguration={},
    )
    if d.get("PrivateDnsName"):
        out["PrivateDnsNameConfiguration"] = x["proof"]
    for k in ("NetworkLoadBalancerArns", "GatewayLoadBalancerArns"):
        if not out[k]:
            del out[k]
    return out


@instead("ec2", "CreateVpcEndpointServiceConfiguration")
def create_service(call):
    p = call.params
    net, gwy = p.get("NetworkLoadBalancerArns") or [], p.get("GatewayLoadBalancerArns") or []
    balancers_of(call, net + gwy)
    id_ = ec2_id("vpce-svc")
    x = SERVICE.make(
        call,
        "vpc-endpoint-service",
        id=id_,
        ServiceName=f"com.amazonaws.vpce.{call.region}.{id_}",
        AcceptanceRequired=str(p.get("AcceptanceRequired", "true")).lower() == "true",
        NetworkLoadBalancerArns=net,
        GatewayLoadBalancerArns=gwy,
        SupportedIpAddressTypes=p.get("SupportedIpAddressTypes") or ["ipv4"],
        SupportedRegions=sorted({call.region, *(p.get("SupportedRegions") or [])}),
        PrivateDnsName=p.get("PrivateDnsName"),
    )
    x.update(allowed={}, notes={}, proof=proof())
    return with_token(call, {"ServiceConfiguration": service(call, x)})


def proof():
    """A name of your own must be proven with a record in its zone."""
    return {
        "State": "pendingVerification",
        "Type": "TXT",
        "Value": "vpce:" + secrets.token_urlsafe(15)[:20],
        "Name": "_" + secrets.token_hex(10),
    }


@instead("ec2", "DescribeVpcEndpointServiceConfigurations")
def describe_services(call):
    return SERVICE.answer(call, "ServiceConfigurations", call.params.get("ServiceIds"), lambda x: service(call, x))


@instead("ec2", "ModifyVpcEndpointServiceConfiguration")
def modify_service(call):
    p = call.params
    x = SERVICE.get(call, p["ServiceId"])
    d = x["data"]
    if p.get("AcceptanceRequired") is not None:
        d["AcceptanceRequired"] = str(p["AcceptanceRequired"]).lower() == "true"
    for field, word in (
        ("NetworkLoadBalancerArns", "NetworkLoadBalancerArns"),
        ("GatewayLoadBalancerArns", "GatewayLoadBalancerArns"),
        ("SupportedIpAddressTypes", "SupportedIpAddressTypes"),
        ("SupportedRegions", "SupportedRegions"),
    ):
        away, new = p.get("Remove" + word) or [], p.get("Add" + word) or []
        d[field] = [v for v in d[field] if v not in away] + [v for v in new if v not in d[field]]
    balancers_of(call, d["NetworkLoadBalancerArns"] + d["GatewayLoadBalancerArns"])
    if p.get("PrivateDnsName"):
        d["PrivateDnsName"], x["proof"] = p["PrivateDnsName"], proof()
    if str(p.get("RemovePrivateDnsName", "")).lower() == "true":
        d["PrivateDnsName"] = None
    return {"Return": True}


@instead("ec2", "DeleteVpcEndpointServiceConfigurations")
def delete_services(call):
    left = []
    for id_ in call.params["ServiceIds"]:
        if id_ not in SERVICE.shelf(call):
            code, words = SERVICE.missing
            left.append({"ResourceId": id_, "Error": {"Code": code, "Message": words.format(id_)}})
        elif [e for e in connections(call, id_) if e["VpcEndpointState"] not in ("deleted", "rejected")]:
            words = "Service has existing active VPC Endpoint connections!"
            left.append({"ResourceId": id_, "Error": {"Code": "ExistingVpcEndpointConnections", "Message": words}})
        else:
            del SERVICE.shelf(call)[id_]
    return {"Unsuccessful": left}


@instead("ec2", "StartVpcEndpointServicePrivateDnsVerification")
def verify(call):  # from the documentation
    x = SERVICE.get(call, call.params["ServiceId"])
    x["proof"]["State"] = "verified"
    return {"ReturnValue": True}


@instead("ec2", "ModifyVpcEndpointServicePermissions")
def modify_allowed(call):
    p = call.params
    x = SERVICE.get(call, p["ServiceId"])
    added = []
    for who in p.get("AddAllowedPrincipals") or []:
        if who not in x["allowed"]:
            kind = (
                "All"
                if who == "*"
                else "Account"
                if who.endswith(":root")
                else who.split(":")[-1].split("/")[0].capitalize()
            )
            x["allowed"][who] = {
                "PrincipalType": kind,
                "Principal": who,
                "ServicePermissionId": ec2_id("vpce-svc-perm"),
                "ServiceId": x["id"],
                "PermissionType": "vpc-endpoint",
            }
            added.append(x["allowed"][who])
    for who in p.get("RemoveAllowedPrincipals") or []:
        x["allowed"].pop(who, None)
    return {**({"AddedPrincipals": added} if added else {}), "ReturnValue": True}


@instead("ec2", "DescribeVpcEndpointServicePermissions")
def allowed(call):
    x = SERVICE.get(call, call.params["ServiceId"])
    found = [{**a, "Tags": []} for a in x["allowed"].values()]
    return {"AllowedPrincipals": [a for a in found if matches(a, call.params.get("Filters"))]}


# --- PrivateLink: who is connected ------------------------------------------------------------------------------------


@before("ec2", "CreateVpcEndpoint")
def service_is_there(call):
    name = call.params.get("ServiceName") or ""
    if name.startswith("com.amazonaws.vpce.") and everywhere(name.split(".")[-1]) is None:
        raise Refuse("InvalidServiceName", f"The Vpc Endpoint Service '{name}' does not exist")


def accepted(call, endpoint):
    """Whether the seller has said yes: at once, or by hand."""
    x = everywhere(endpoint.service_name.split(".")[-1])
    if x is None or not x["data"].get("AcceptanceRequired"):
        return "available"
    return x.setdefault("answers", {}).get(endpoint.id, "pendingAcceptance")


@after("ec2", "CreateVpcEndpoint", "DescribeVpcEndpoints")
def waiting(call):
    found = [call.answer["VpcEndpoint"]] if "VpcEndpoint" in call.answer else call.answer["VpcEndpoints"]
    for e in found:
        own = call.state().vpc_end_points.get(e["VpcEndpointId"])
        if own and own.service_name.startswith("com.amazonaws.vpce.") and e["State"] in ("available", "pending"):
            word = accepted(call, own)
            e["State"] = e["State"] if word == "available" else word


def connections(call, id_=None):
    out = []
    for e in call.state().vpc_end_points.values():
        name = e.service_name.split(".")[-1]
        if e.service_name.startswith("com.amazonaws.vpce.") and name in SERVICE.shelf(call) and id_ in (None, name):
            state = "deleted" if e.state == "deleted" else accepted(call, e)
            out.append(
                {
                    "ServiceId": name,
                    "VpcEndpointId": e.id,
                    "VpcEndpointOwner": ACCOUNT,
                    "VpcEndpointState": state,
                    "CreationTimestamp": e.creation_timestamp,
                    "NetworkLoadBalancerArns": SERVICE.shelf(call)[name]["data"]["NetworkLoadBalancerArns"],
                    "IpAddressType": "ipv4",
                    "VpcEndpointRegion": call.region,
                }
            )
    return out


# from the documentation
@instead("ec2", "DescribeVpcEndpointConnections")
def describe_connections(call):
    return {"VpcEndpointConnections": [c for c in connections(call) if matches(c, call.params.get("Filters"))]}


@instead("ec2", "AcceptVpcEndpointConnections", "RejectVpcEndpointConnections")
def answer_connections(call):
    x = SERVICE.get(call, call.params["ServiceId"])
    word = "available" if call.operation[0] == "A" else "rejected"
    x.setdefault("answers", {}).update({i: word for i in call.params["VpcEndpointIds"]})
    return {"Unsuccessful": []}


NOTE = Kind(
    "vpce-nfn",
    "ConnectionNotificationId",
    ("InvalidConnectionNotification", "The connection notification {} does not exist"),
    state=None,
    wait=0,
    seen=0,
)


def note(x):
    out = NOTE.view(x, tags=False)
    return {**out, "ConnectionNotificationType": "Topic", "ConnectionNotificationState": "Enabled"}


@instead("ec2", "CreateVpcEndpointConnectionNotification")
def create_note(call):
    p = call.params
    x = NOTE.make(
        call,
        ServiceId=p.get("ServiceId"),
        VpcEndpointId=p.get("VpcEndpointId"),
        ConnectionNotificationArn=p["ConnectionNotificationArn"],
        ConnectionEvents=list(p["ConnectionEvents"]),
    )
    return with_token(call, {"ConnectionNotification": note(x)})


@instead("ec2", "DescribeVpcEndpointConnectionNotifications")
def describe_notes(call):
    ids = call.params.get("ConnectionNotificationId")
    return {"ConnectionNotificationSet": NOTE.all(call, [ids] if ids else None, note)}


@instead("ec2", "ModifyVpcEndpointConnectionNotification")
def modify_note(call):
    x = NOTE.get(call, call.params["ConnectionNotificationId"])
    for k in ("ConnectionNotificationArn", "ConnectionEvents"):
        if call.params.get(k):
            x["data"][k] = deepcopy(call.params[k])
    return {"ReturnValue": True}


@instead("ec2", "DeleteVpcEndpointConnectionNotifications")
def delete_notes(call):
    for i in call.params["ConnectionNotificationIds"]:
        NOTE.shelf(call).pop(i, None)
    return {"Unsuccessful": []}


@instead("ec2", "ModifyVpcEndpointServicePayerResponsibility", "ModifyVpcEndpointPayerResponsibility")
def payer(call):
    return {"ReturnValue": True}
