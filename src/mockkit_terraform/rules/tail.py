"""What was still missing for networks: trust stores, Instance Connect endpoints, more addresses for NAT gateways, and other
small things of EC2. All from the documentation."""

from ..layer import ACCOUNT, Ready, Refuse, after, backend, before, instead, now
from ..shelves import arn, deepcopy, shelf, short_id, since
from ..things import Kind, matches, with_token
from .connections import GATE, POLICY, TABLE
from .servers import DHCP, hexid

# --- certificates of clients (load balancers) -------------------------------------------------------------------------


def bundle(call, bucket, key, what):
    """The file must be there."""
    b = backend("s3").buckets.get(bucket)
    if b is None or key not in b.keys:
        code = "CaCertificatesBundleNotFound" if what == "ca" else "RevocationContentNotFound"
        raise Refuse(code, f"The file s3://{bucket}/{key} was not found")  # words not checked
    return b.keys[key].value.decode(errors="replace")


def stores(call):
    return shelf(call, "trust stores")


def store(call, arn_=None):
    x = stores(call).get(arn_ or call.params["TrustStoreArn"])
    if x is None:
        raise Refuse("TrustStoreNotFound", f"Trust store '{arn_ or call.params['TrustStoreArn']}' not found")
    return x


def shown(x):
    out = {"Name": x["name"], "TrustStoreArn": x["arn"], "NumberOfCaCertificates": x["count"]}
    out["Status"] = "ACTIVE" if since(x["born"]) > 1 else "CREATING"
    return {**out, "TotalRevokedEntries": sum(r["NumberOfRevokedEntries"] for r in x["revoked"].values())}


@instead("elbv2", "CreateTrustStore")
def create_store(call):
    p = call.params
    if any(x["name"] == p["Name"] for x in stores(call).values()):
        raise Refuse("DuplicateTrustStoreName", f"A trust store with the name '{p['Name']}' already exists")
    count = bundle(call, p["CaCertificatesBundleS3Bucket"], p["CaCertificatesBundleS3Key"], "ca").count("BEGIN CERT")
    if not count:
        raise Refuse("InvalidCaCertificatesBundle", "The CA certificates bundle is not valid")  # words not checked
    a = arn(call, f"truststore/{p['Name']}/{short_id(16)}", "elasticloadbalancing")
    stores(call)[a] = {"name": p["Name"], "arn": a, "count": count, "revoked": {}, "born": now()}
    call.state().tagging_service.tag_resource(a, deepcopy(p.get("Tags") or []))
    return {"TrustStores": [shown(stores(call)[a])]}


@instead("elbv2", "DescribeTrustStores")
def describe_stores(call):
    arns, names = call.params.get("TrustStoreArns"), call.params.get("Names")
    if arns:
        found = [store(call, a) for a in arns]
    else:
        found = [x for x in stores(call).values() if not names or x["name"] in names]
        if names and not found:
            raise Refuse("TrustStoreNotFound", "One or more trust stores not found")
    return {"TrustStores": [shown(x) for x in found]}


@instead("elbv2", "ModifyTrustStore")
def modify_store(call):
    p, x = call.params, store(call)
    x["count"] = bundle(call, p["CaCertificatesBundleS3Bucket"], p["CaCertificatesBundleS3Key"], "ca").count(
        "BEGIN CERT"
    )
    return {"TrustStores": [shown(x)]}


def users(call, arn_):
    """The load balancers with a listener that trusts this store."""
    trust = lambda l: shelf(call, "mutual").get(l.arn) or {}
    return [
        b.arn
        for b in call.state().load_balancers.values()
        for l in b.listeners.values()
        if trust(l).get("TrustStoreArn") == arn_
    ]


@instead("elbv2", "DeleteTrustStore")
def delete_store(call):
    x = store(call)
    if users(call, x["arn"]):
        raise Refuse("TrustStoreInUse", f"Trust store '{x['arn']}' is currently in use by a listener")
    del stores(call)[x["arn"]]
    return {}


@instead("elbv2", "DescribeTrustStoreAssociations")
def store_users(call):
    return {"TrustStoreAssociations": [{"ResourceArn": a} for a in users(call, store(call)["arn"])]}


@instead("elbv2", "AddTrustStoreRevocations")
def revoke(call):
    x, out = store(call), []
    for c in call.params["RevocationContents"]:
        text, id_ = bundle(call, c["S3Bucket"], c["S3Key"], "crl"), max(x["revoked"], default=0) + 1
        x["revoked"][id_] = {
            "TrustStoreArn": x["arn"],
            "RevocationId": id_,
            "RevocationType": c.get("RevocationType") or "CRL",
            "NumberOfRevokedEntries": text.count("BEGIN X509 CRL"),
        }
        out.append(x["revoked"][id_])
    return {"TrustStoreRevocations": out}


@instead("elbv2", "DescribeTrustStoreRevocations")
def revocations(call):
    x, ids = store(call), [int(i) for i in call.params.get("RevocationIds") or []]
    if any(i not in x["revoked"] for i in ids):
        raise Refuse("RevocationIdNotFound", "One or more revocation IDs not found")
    return {"TrustStoreRevocations": [r for i, r in x["revoked"].items() if not ids or i in ids]}


@instead("elbv2", "RemoveTrustStoreRevocations")
def unrevoke(call):
    for i in call.params["RevocationIds"]:
        store(call)["revoked"].pop(int(i), None)
    return {}


@after("elbv2", "CreateListener", "ModifyListener", "DescribeListeners")
def mutual(call):
    """moto forgets how the clients of a listener prove who they are."""
    kept = shelf(call, "mutual")
    for l in call.answer["Listeners"]:
        asked = call.params.get("MutualAuthentication")
        if asked:
            if asked.get("TrustStoreArn"):
                store(call, asked["TrustStoreArn"])
            kept[l["ListenerArn"]] = {
                k: str(v).lower() == "true" if k == "IgnoreClientCertificateExpiry" else v for k, v in asked.items()
            }
        if l["ListenerArn"] in kept:
            l["MutualAuthentication"] = deepcopy(kept[l["ListenerArn"]])
            if l["MutualAuthentication"].get("Mode") == "verify":
                l["MutualAuthentication"].setdefault("IgnoreClientCertificateExpiry", False)
                l["MutualAuthentication"].setdefault("AdvertiseTrustStoreCaNames", "off")
                l["MutualAuthentication"]["TrustStoreAssociationStatus"] = "active"


# --- rules of listeners -----------------------------------------------------------------------------------------------


@after("elbv2", "CreateRule", "DescribeRules", "ModifyRule")
def rules_in_full(call):
    """AWS repeats a condition in its old short form, too."""
    for r in call.answer["Rules"]:
        r.setdefault("Transforms", [])
        for c in r.get("Conditions") or []:
            config = {"path-pattern": "PathPatternConfig", "host-header": "HostHeaderConfig"}.get(c.get("Field"))
            values = (c.get(config) or {}).get("Values") or c.get("Values") or []
            if config and values:
                c.update({"Values": list(values), config: {**(c.get(config) or {}), "Values": list(values)}})


@after("elbv2", "AddListenerCertificates")
def only_the_new(call):
    call.answer["Certificates"] = [
        {"CertificateArn": c["CertificateArn"], "IsDefault": False} for c in call.params["Certificates"]
    ]


# --- a way in for administrators --------------------------------------------------------------------------------------

DOOR = Kind(
    "eice",
    "InstanceConnectEndpointId",
    ("InvalidInstanceConnectEndpointId.NotFound", "The instance connect endpoint ID '{}' does not exist"),
    words=("create-in-progress", "create-complete", "delete-in-progress", "delete-complete"),
    seen=60,
)


@instead("ec2", "CreateInstanceConnectEndpoint")
def create_door(call):
    p, ec2 = call.params, call.state()
    subnet = ec2.get_subnet(p["SubnetId"])
    if any(x["data"]["VpcId"] == subnet.vpc_id and not x["gone"] for x in DOOR.shelf(call).values()):
        raise Refuse(
            "ResourceLimitExceeded", "You have reached the limit of 1 endpoint for this VPC"
        )  # words not checked
    card = ec2.create_network_interface(subnet, None)
    x = DOOR.make(
        call,
        "instance-connect-endpoint",
        OwnerId=ACCOUNT,
        NetworkInterfaceIds=[card.id],
        VpcId=subnet.vpc_id,
        AvailabilityZone=subnet.availability_zone,
        AvailabilityZoneId=subnet.availability_zone_id,
        CreatedAt=now().replace(microsecond=0),
        SubnetId=subnet.id,
        PreserveClientIp=str(p.get("PreserveClientIp", "false")).lower() == "true",
        SecurityGroupIds=p.get("SecurityGroupIds") or [ec2.get_default_security_group(subnet.vpc_id).id],
        IpAddressType=p.get("IpAddressType") or "ipv4",
    )
    name = f"{x['id']}.{short_id(8)}.ec2-instance-connect-endpoint.{call.region}.amazonaws.com"
    x["data"].update(
        InstanceConnectEndpointArn=arn(call, "instance-connect-endpoint/" + x["id"]),
        DnsName=name,
        FipsDnsName=name.replace("ec2-instance", "fips.ec2-instance"),
    )
    first = door(x)
    first.pop("AvailabilityZone")
    first.pop("AvailabilityZoneId")
    return with_token(call, {"InstanceConnectEndpoint": first})


def door(x, tags=True):
    """Its card and its names are there when it is ready, and go first."""
    out = {**DOOR.view(x, tags), "StateMessage": ""}
    if out["State"] == "create-complete":
        new = {k: out[k].replace("amazonaws.com", "api.aws") for k in ("DnsName", "FipsDnsName")}
        out["PublicDnsNames"] = {"Ipv4": {k: out[k] for k in new}, "Dualstack": new}
    else:
        del out["DnsName"], out["FipsDnsName"]
        out["NetworkInterfaceIds"] = []
    return out


@instead("ec2", "DescribeInstanceConnectEndpoints")
def describe_doors(call):
    return DOOR.answer(call, "InstanceConnectEndpoints", call.params.get("InstanceConnectEndpointIds"), door)


@instead("ec2", "ModifyInstanceConnectEndpoint")
def modify_door(call):
    x = DOOR.get(call, call.params["InstanceConnectEndpointId"], alive=True)
    if call.params.get("SecurityGroupIds"):
        x["data"]["SecurityGroupIds"] = list(call.params["SecurityGroupIds"])
    if "PreserveClientIp" in call.params:
        x["data"]["PreserveClientIp"] = str(call.params["PreserveClientIp"]).lower() == "true"
    return {"Return": True}


@instead("ec2", "DeleteInstanceConnectEndpoint")
def delete_door(call):
    x = DOOR.drop(call, call.params["InstanceConnectEndpointId"])
    for card in x["data"]["NetworkInterfaceIds"]:
        call.state().enis.pop(card, None)
    return {"InstanceConnectEndpoint": door(x, tags=False)}


# --- more addresses for a NAT gateway ---------------------------------------------------------------------------------


def nat(call):
    g = call.state().nat_gateways.get(call.params["NatGatewayId"])
    if g is None:
        raise Refuse("NatGatewayNotFound", f"The Nat Gateway {call.params['NatGatewayId']} was not found")
    return g


def more_addresses(call, id_):
    return shelf(call, "nat more").setdefault(id_, {})


@instead("ec2", "AssociateNatGatewayAddress")
def add_address(call):
    g, ec2 = nat(call), call.state()
    for id_ in call.params["AllocationIds"]:
        own = next((a for a in ec2.addresses if a.allocation_id == id_), None)
        if own is None:
            raise Refuse("InvalidAllocationID.NotFound", f"The allocation ID '{id_}' does not exist")
        card = ec2.create_network_interface(ec2.get_subnet(g.subnet_id), None)
        ec2.associate_address(eni=card, allocation_id=id_)
        more_addresses(call, g.id)[own.association_id] = {
            "AllocationId": id_,
            "NetworkInterfaceId": g._eni.id,
            "PrivateIp": card.private_ip_address,
            "PublicIp": own.public_ip,
            "AssociationId": own.association_id,
            "IsPrimary": False,
            "Status": "succeeded",
        }
        ec2.enis.pop(card.id, None)
    return {"NatGatewayId": g.id, "NatGatewayAddresses": list(more_addresses(call, g.id).values())}


@instead("ec2", "DisassociateNatGatewayAddress")
def drop_address(call):
    g, gone = nat(call), []
    for id_ in call.params["AssociationIds"]:
        x = more_addresses(call, g.id).pop(id_, None)
        if x:
            call.state().disassociate_address(association_id=id_)
            gone.append({**x, "Status": "disassociating"})
    return {"NatGatewayId": g.id, "NatGatewayAddresses": gone}


@instead("ec2", "AssignPrivateNatGatewayAddress")
def add_private(call):
    g, p = nat(call), call.params
    wanted = p.get("PrivateIpAddresses") or [None] * int(p.get("PrivateIpAddressCount") or 1)
    for ip in wanted:
        card = call.state().create_network_interface(call.state().get_subnet(g.subnet_id), ip)
        call.state().enis.pop(card.id, None)
        ip = card.private_ip_address
        more_addresses(call, g.id)[ip] = {
            "NetworkInterfaceId": g._eni.id,
            "PrivateIp": ip,
            "IsPrimary": False,
            "Status": "succeeded",
        }
    return {"NatGatewayId": g.id, "NatGatewayAddresses": list(more_addresses(call, g.id).values())}


@instead("ec2", "UnassignPrivateNatGatewayAddress")
def drop_private(call):
    g = nat(call)
    gone = [more_addresses(call, g.id).pop(ip, None) for ip in call.params["PrivateIpAddresses"]]
    return {"NatGatewayId": g.id, "NatGatewayAddresses": [{**x, "Status": "unassigning"} for x in gone if x]}


@after("ec2", "DescribeNatGateways")
def all_addresses(call):
    for g in call.answer["NatGateways"]:
        g["NatGatewayAddresses"] = (g.get("NatGatewayAddresses") or []) + list(
            more_addresses(call, g["NatGatewayId"]).values()
        )


@before("ec2", "DeleteNatGateway")
def free_addresses(call):
    for x in more_addresses(call, call.params["NatGatewayId"]).values():
        if x.get("AssociationId"):
            call.state().disassociate_address(association_id=x["AssociationId"])


# --- the DHCP options that every region has ---------------------------------------------------------------------------


@before("ec2", "DescribeDhcpOptions")
def default_options(call):
    """moto knows them only by the word default."""
    ids = call.params.get("DhcpOptionsIds") or []
    id_ = DHCP.setdefault(call.region, hexid("dopt"))
    name = "ec2.internal" if call.region == "us-east-1" else f"{call.region}.compute.internal"
    own = {
        "OwnerId": ACCOUNT,
        "Tags": shelf(call, "dhcp tags").get(id_, []),
        "DhcpOptionsId": id_,
        "DhcpConfigurations": [
            {"Key": "domain-name", "Values": [{"Value": name}]},
            {"Key": "domain-name-servers", "Values": [{"Value": "AmazonProvidedDNS"}]},
        ],
    }
    if ids == [id_]:
        raise Ready({"DhcpOptions": [own]})
    values = [v for f in call.params.get("Filters") or [] if f["Name"] == "value" for v in f["Values"]]
    if not ids and name in values:
        raise Ready({"DhcpOptions": [own]})


@before("ec2", "CreateTags", "DeleteTags")
def tags_of_default_options(call):
    id_ = DHCP.get(call.region)
    if id_ and call.params["Resources"] == [id_]:
        names = {t["Key"] for t in call.params.get("Tags") or []}
        kept = [t for t in shelf(call, "dhcp tags").get(id_, []) if t["Key"] not in names]
        new = deepcopy(call.params.get("Tags") or []) if call.operation == "CreateTags" else []
        shelf(call, "dhcp tags")[id_] = kept + new
        raise Ready({})


# --- how fast the network is, and what must be encrypted --------------------------------------------------------------


@instead("ec2", "EnableAwsNetworkPerformanceMetricSubscription", "DisableAwsNetworkPerformanceMetricSubscription")
def measure(call):
    p, things = call.params, shelf(call, "measured")
    key = tuple(p.get(k) for k in ("Source", "Destination", "Metric", "Statistic"))
    if call.operation[0] == "E":
        things[key] = True
    else:
        things.pop(key, None)
    return {"Output": True}


@instead("ec2", "DescribeAwsNetworkPerformanceMetricSubscriptions")
def measured(call):
    names = ("Source", "Destination", "Metric", "Statistic")
    found = [{**dict(zip(names, k, strict=True)), "Period": "five-minutes"} for k in shelf(call, "measured")]
    return {"Subscriptions": [d for d in found if matches(d, call.params.get("Filters"))]}


SCOPE = Kind(
    "nis",
    "NetworkInsightsAccessScopeId",
    ("InvalidNetworkInsightsAccessScopeId.NotFound", "The networkInsightsAccessScope ID '{}' does not exist"),
    state=None,
    wait=0,
    seen=0,
)


@instead("ec2", "CreateNetworkInsightsAccessScope")
def create_scope(call):
    x = SCOPE.make(call, "network-insights-access-scope", CreatedDate=now(), UpdatedDate=now())
    x["data"]["NetworkInsightsAccessScopeArn"] = arn(call, "network-insights-access-scope/" + x["id"])
    x["content"] = {k: deepcopy(call.params.get(k) or []) for k in ("MatchPaths", "ExcludePaths")}
    return {
        "NetworkInsightsAccessScope": SCOPE.view(x),
        "NetworkInsightsAccessScopeContent": {"NetworkInsightsAccessScopeId": x["id"], **x["content"]},
    }


@instead("ec2", "DescribeNetworkInsightsAccessScopes")
def describe_scopes(call):
    return SCOPE.answer(call, "NetworkInsightsAccessScopes", call.params.get("NetworkInsightsAccessScopeIds"))


@instead("ec2", "GetNetworkInsightsAccessScopeContent")
def content(call):
    x = SCOPE.get(call, call.params["NetworkInsightsAccessScopeId"])
    return {"NetworkInsightsAccessScopeContent": {"NetworkInsightsAccessScopeId": x["id"], **x["content"]}}


@instead("ec2", "DeleteNetworkInsightsAccessScope")
def delete_scope(call):
    SCOPE.get(call, call.params["NetworkInsightsAccessScopeId"])
    del SCOPE.shelf(call)[call.params["NetworkInsightsAccessScopeId"]]
    return {"NetworkInsightsAccessScopeId": call.params["NetworkInsightsAccessScopeId"]}


CONTROL = Kind(
    "vpcec",
    "VpcEncryptionControlId",
    ("InvalidVpcEncryptionControlId.NotFound", "The VPC encryption control ID '{}' does not exist"),
    words=("creating", "available", "deleting", "deleted"),
    seen=0,
)
EXCEPT = (
    "InternetGateway",
    "EgressOnlyInternetGateway",
    "NatGateway",
    "VirtualPrivateGateway",
    "VpcPeering",
    "Lambda",
    "VpcLattice",
    "ElasticFileSystem",
)


@instead("ec2", "CreateVpcEncryptionControl")
def create_control(call):
    call.state().get_vpc(call.params["VpcId"])
    off = {k: {"State": "disabled", "StateMessage": "succeeded"} for k in EXCEPT}
    x = CONTROL.make(
        call,
        "vpc-encryption-control",
        VpcId=call.params["VpcId"],
        Mode="monitor",
        ResourceExclusions=off,
    )
    return {"VpcEncryptionControl": CONTROL.view(x)}


@instead("ec2", "DescribeVpcEncryptionControls")
def describe_controls(call):
    if call.params.get("VpcIds"):
        call.params.setdefault("Filters", []).append({"Name": "vpc-id", "Values": call.params["VpcIds"]})
    return CONTROL.answer(call, "VpcEncryptionControls", call.params.get("VpcEncryptionControlIds"))


@instead("ec2", "ModifyVpcEncryptionControl")
def modify_control(call):
    p = call.params
    x = CONTROL.get(call, p["VpcEncryptionControlId"], alive=True)
    x["data"]["Mode"] = p.get("Mode") or x["data"]["Mode"]
    for k in EXCEPT:
        if p.get(k + "Exclusion"):
            state = "enabled" if p[k + "Exclusion"] == "enable" else "disabled"
            x["data"]["ResourceExclusions"][k] = {"State": state, "StateMessage": "succeeded"}
    return {"VpcEncryptionControl": CONTROL.view(x)}


@instead("ec2", "DeleteVpcEncryptionControl")
def delete_control(call):
    return {"VpcEncryptionControl": CONTROL.view(CONTROL.drop(call, call.params["VpcEncryptionControlId"]))}


# --- transit gateways: who pays, and tables of policies ---------------------------------------------------------------

METER = Kind(
    "tgw-mp",
    "TransitGatewayMeteringPolicyId",
    (
        "InvalidTransitGatewayMeteringPolicyId.NotFound",
        "Transit Gateway Metering Policy {} was deleted or does not exist.",
    ),
    seen=0,
)


@instead("ec2", "CreateTransitGatewayMeteringPolicy")
def create_meter(call):
    GATE.get(call, call.params["TransitGatewayId"], alive=True)
    x = METER.make(
        call,
        "transit-gateway-metering-policy",
        TransitGatewayId=call.params["TransitGatewayId"],
        MiddleboxAttachmentIds=call.params.get("MiddleboxAttachmentIds") or [],
        UpdateEffectiveAt=now(),
    )
    x["entries"] = {}
    return {"TransitGatewayMeteringPolicy": METER.view(x)}


@instead("ec2", "DescribeTransitGatewayMeteringPolicies")
def describe_meters(call):
    return METER.answer(call, "TransitGatewayMeteringPolicies", call.params.get("TransitGatewayMeteringPolicyIds"))


@instead("ec2", "ModifyTransitGatewayMeteringPolicy")
def modify_meter(call):
    p = call.params
    x = METER.get(call, p["TransitGatewayMeteringPolicyId"], alive=True)
    have = [a for a in x["data"]["MiddleboxAttachmentIds"] if a not in (p.get("RemoveMiddleboxAttachmentIds") or [])]
    x["data"]["MiddleboxAttachmentIds"] = have + (p.get("AddMiddleboxAttachmentIds") or [])
    return {"TransitGatewayMeteringPolicy": {**METER.view(x), "State": "modifying"}}


@instead("ec2", "DeleteTransitGatewayMeteringPolicy")
def delete_meter(call):
    return {"TransitGatewayMeteringPolicy": METER.view(METER.drop(call, call.params["TransitGatewayMeteringPolicyId"]))}


def entry(call, x):
    return {k: v for k, v in x.items() if k not in ("TransitGatewayMeteringPolicyId", "Action", "Version", "DryRun")}


@instead("ec2", "CreateTransitGatewayMeteringPolicyEntry")
def create_entry(call):
    p = call.params
    x = METER.get(call, p["TransitGatewayMeteringPolicyId"], alive=True)
    rule = {k: v for k, v in entry(call, p).items() if k not in ("PolicyRuleNumber", "MeteredAccount")}
    made = {
        "PolicyRuleNumber": str(p["PolicyRuleNumber"]),
        "MeteredAccount": p.get("MeteredAccount"),
        "State": "available",
    }
    x["entries"][made["PolicyRuleNumber"]] = {**made, "UpdatedAt": now(), "MeteringPolicyRule": deepcopy(rule)}
    return {"TransitGatewayMeteringPolicyEntry": x["entries"][made["PolicyRuleNumber"]]}


@instead("ec2", "GetTransitGatewayMeteringPolicyEntries")
def entries(call):
    x = METER.get(call, call.params["TransitGatewayMeteringPolicyId"])
    found = list(x["entries"].values())
    return {"TransitGatewayMeteringPolicyEntries": [d for d in found if matches(d, call.params.get("Filters"))]}


@instead("ec2", "DeleteTransitGatewayMeteringPolicyEntry")
def delete_entry(call):
    x = METER.get(call, call.params["TransitGatewayMeteringPolicyId"])
    gone = x["entries"].pop(str(call.params["PolicyRuleNumber"]), None)
    if gone is None:
        raise Refuse("InvalidPolicyRuleNumber.NotFound", "The policy rule does not exist")  # words not checked
    return {"TransitGatewayMeteringPolicyEntry": {**gone, "State": "deleted"}}


@instead("ec2", "CreateTransitGatewayPolicyTableEntry")
def create_policy(call):
    p = call.params
    x = POLICY.get(call, p["TransitGatewayPolicyTableId"], alive=True)
    TABLE.get(call, p["TargetRouteTableId"], alive=True)
    made = {
        "PolicyRuleNumber": str(p["PolicyRuleNumber"]),
        "PolicyRule": deepcopy(p.get("PolicyRule") or {}),
        "TargetRouteTableId": p["TargetRouteTableId"],
        "State": "active",
    }
    x.setdefault("entries", {})[made["PolicyRuleNumber"]] = made
    return {"TransitGatewayPolicyTableEntry": made}


@instead("ec2", "GetTransitGatewayPolicyTableEntries")
def policies(call):
    x = POLICY.get(call, call.params["TransitGatewayPolicyTableId"])
    found = list(x.get("entries", {}).values())
    return {"TransitGatewayPolicyTableEntries": [d for d in found if matches(d, call.params.get("Filters"))]}


@instead("ec2", "DeleteTransitGatewayPolicyTableEntry")
def delete_policy(call):
    x = POLICY.get(call, call.params["TransitGatewayPolicyTableId"])
    gone = x.get("entries", {}).pop(str(call.params["PolicyRuleNumber"]), None)
    if gone is None:
        raise Refuse("InvalidPolicyRuleNumber.NotFound", "The policy rule does not exist")  # words not checked
    return {"TransitGatewayPolicyTableEntry": {**gone, "State": "deleted"}}
