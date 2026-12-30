"""Networks of EC2: zones, IPv6, network ACLs, DHCP options, prefix lists, NAT gateways, endpoints and flow logs."""

import ipaddress
import json
import random
import secrets
import string

import moto.ec2.models.vpcs as vpcs
from botocore.session import get_session
from moto.ec2.models.elastic_network_interfaces import NetworkInterface
from moto.ec2.models.subnets import Subnet
from moto.ec2.utils import random_private_ip

from ..layer import ACCOUNT, Refuse, after, backend, before, now
from ..people import trusts
from ..shelves import deepcopy, ec2_id, shelf, since

WAIT = 2  # seconds until something is ready, or gone. On AWS up to 3 minutes
PLACES = {  # region: (country, part of it), as DescribeAvailabilityZones says it
    "us-east-1": ("United States of America", "Virginia"),
    "us-east-2": ("United States of America", "Ohio"),
    "us-west-1": ("United States of America", "California"),
    "us-west-2": ("United States of America", "Oregon"),
}
SIX = {"us-east-1": "2600:1f18", "us-east-2": "2600:1f16", "us-west-1": "2600:1f1c", "us-west-2": "2600:1f14"}


def random_ipv6():
    return f"2600:1f18:{secrets.randbelow(0xEFFF) + 0x1000:x}:{secrets.token_hex(1)}00::/56"


vpcs.random_ipv6_cidr = random_ipv6


def tags_asked(call, kind=None):
    """The tags of a request that makes something."""
    specs = call.params.get("TagSpecifications") or []
    return [t for s in specs if kind in (None, s.get("ResourceType")) for t in deepcopy(s.get("Tags") or [])]


def one_or_all(call, one, all_):
    return [call.answer[one]] if one in call.answer else call.answer.get(all_, [])


def same_token(call):
    """AWS repeats the token of the request."""
    if call.params.get("ClientToken"):
        call.answer["ClientToken"] = call.params["ClientToken"]


def region_name(region):
    data = get_session().get_data("endpoints")["partitions"][0]["regions"]
    return data.get(region, {}).get("description", region)


@after("ec2", "DescribeAvailabilityZones")
def zones(call):
    for z in call.answer["AvailabilityZones"]:
        z.update(OptInStatus="opt-in-not-required", NetworkBorderGroup=call.region, Messages=[])
        z.update(GroupName=f"{call.region}-zg-1", GroupLongName=region_name(call.region) + " 1")
        if call.region in PLACES:
            z["Geography"], z["SubGeography"] = ([{"Name": n}] for n in PLACES[call.region])


# --- networks and subnets with IPv6 -----------------------------------------------------------------------------------

_filter = Subnet.get_filter_value


def subnet_filter(self, filter_name, method_name=None):
    if filter_name in ("ipv6-cidr-block-association.association-id", "ipv6CidrBlockAssociationSet.associationId"):
        return list(self.ipv6_cidr_block_associations)
    if filter_name == "ipv6-cidr-block-association.state":
        return ["associated" for _ in self.ipv6_cidr_block_associations]
    return _filter(self, filter_name, method_name)


Subnet.get_filter_value = subnet_filter


@after("ec2", "CreateVpc", "DescribeVpcs", "AssociateVpcCidrBlock")
def six_of_networks(call):
    found = one_or_all(call, "Vpc", "Vpcs")
    sets = [a for v in found for a in v.get("Ipv6CidrBlockAssociationSet") or []]
    if call.answer.get("Ipv6CidrBlockAssociation"):
        sets.append(call.answer["Ipv6CidrBlockAssociation"])
    for a in sets:
        a["NetworkBorderGroup"] = a.get("NetworkBorderGroup") or call.region
        a["Ipv6Pool"] = a.get("Ipv6Pool") or "Amazon"
        a.update(Ipv6AddressAttribute="public", IpSource="amazon")
        if call.operation != "DescribeVpcs":
            a.update(Ipv6CidrBlock="", Ipv6CidrBlockState={"State": "associating"})


@after("ec2", "CreateSubnet", "DescribeSubnets", "AssociateSubnetCidrBlock")
def six_of_subnets(call):
    sets = [a for s in one_or_all(call, "Subnet", "Subnets") for a in s.get("Ipv6CidrBlockAssociationSet") or []]
    if call.answer.get("Ipv6CidrBlockAssociation"):
        sets.append(call.answer["Ipv6CidrBlockAssociation"])
    for a in sets:
        state = a.get("Ipv6CidrBlockState") or {}
        while isinstance(state.get("State"), dict):
            state = state["State"]
        state = "associated" if call.operation == "DescribeSubnets" else "associating"
        a["Ipv6CidrBlockState"] = {"State": state}
        if call.operation != "CreateSubnet":
            a.update(Ipv6AddressAttribute="public", IpSource="amazon")


# --- network ACLs -----------------------------------------------------------------------------------------------------

NUMBERS = {"tcp": "6", "udp": "17", "icmp": "1", "icmpv6": "58"}


def has_six(call, vpc_id):
    vpc = call.state().vpcs.get(vpc_id)
    return bool(vpc and vpc.ipv6_cidr_block_association_set)


@after("ec2", "CreateNetworkAcl", "DescribeNetworkAcls")
def acls(call):
    """The last rule of each direction refuses everything. With IPv6 there is another one for it."""
    made = call.operation == "CreateNetworkAcl"
    for a in one_or_all(call, "NetworkAcl", "NetworkAcls"):
        entries = {(e["Egress"], e["RuleNumber"]): e for e in a.get("Entries") or []}
        for out in (True, False):
            entries.setdefault((out, 32767), {"CidrBlock": "0.0.0.0/0", "RuleAction": "deny", "Protocol": "-1"})
            if has_six(call, a["VpcId"]):
                more = {32768: "deny", 101: "allow"} if a.get("IsDefault") else {32768: "deny"}
                for n, action in more.items():
                    entries.setdefault((out, n), {"Ipv6CidrBlock": "::/0", "RuleAction": action, "Protocol": "-1"})
        for (out, n), e in entries.items():
            e.update(Egress=out, RuleNumber=n, Protocol=NUMBERS.get(str(e["Protocol"]), str(e["Protocol"])))
            for k in ("CidrBlock", "Ipv6CidrBlock"):
                if not e.get(k):
                    e.pop(k, None)
            if e["Protocol"] not in ("6", "17"):
                e.pop("PortRange", None)
            if e["Protocol"] not in ("1", "58"):
                e.pop("IcmpTypeCode", None)
            if made:
                e.setdefault("PortRange", {})
                e.setdefault("IcmpTypeCode", {})
        a.update(Entries=[entries[k] for k in sorted(entries, key=lambda k: (not k[0], k[1]))], OwnerId=ACCOUNT)
        a.setdefault("Tags", [])
        a.setdefault("Associations", [])
        a.setdefault("IsDefault", False)
    same_token(call) if made else None


# --- DHCP options -----------------------------------------------------------------------------------------------------


@after("ec2", "CreateDhcpOptions", "DescribeDhcpOptions")
def dhcp(call):
    if call.operation == "CreateDhcpOptions":
        made = call.answer["DhcpOptions"]
        shelf(call, "dhcp tags")[made["DhcpOptionsId"]] = tags_asked(call)
        call.state().dhcp_options_sets[made["DhcpOptionsId"]].add_tags({t["Key"]: t["Value"] for t in tags_asked(call)})
    found = call.answer["DhcpOptions"]
    for d in found if isinstance(found, list) else [found]:
        d["OwnerId"] = ACCOUNT
        if not d.get("Tags"):
            d["Tags"] = shelf(call, "dhcp tags").get(d["DhcpOptionsId"], [])


@before("ec2", "DisassociateAddress")
def link_must_exist(call):
    id_ = call.params.get("AssociationId")
    if id_ and not any(a.association_id == id_ for a in call.state().addresses):
        raise Refuse("InvalidAssociationID.NotFound", f"The association ID '{id_}' does not exist")


@after("ec2", "CreateEgressOnlyInternetGateway")
def egress_only(call):
    same_token(call)


# --- prefix lists -----------------------------------------------------------------------------------------------------

LISTS = {"s3": "pl-63a5400a", "dynamodb": "pl-02cd2c6b"}  # those of us-east-1
RANGES = {
    "s3": "16.182.0.0/16 54.231.0.0/16 3.5.0.0/19 52.216.0.0/15 16.15.156.0/22 16.15.96.0/20 16.15.160.0/19 18.34.0.0/19 "
    "16.15.64.0/19 3.2.103.0/24 18.34.232.0/21 16.15.192.0/18 16.15.112.0/21 16.15.120.0/22".split(),
    "dynamodb": "3.218.182.0/24 3.218.180.0/23 52.94.0.0/22 52.119.224.0/20".split(),
}


def aws_list(call, id_):
    """Terraform and routes see the same ID of the list of S3 and DynamoDB."""
    x = call.state().managed_prefix_lists.get(id_)
    return x.prefix_list_name.rsplit(".", 1)[-1] if x and x.owner_id != ACCOUNT else None


@before("ec2", "DescribePrefixLists", "DescribeManagedPrefixLists", "CreateVpcEndpoint", "DescribeRouteTables")
def known_lists(call):
    """moto gives the lists of AWS random IDs."""
    lists = call.state().managed_prefix_lists
    for id_, x in list(lists.items()):
        service = x.prefix_list_name.rsplit(".", 1)[-1]
        if x.prefix_list_name.startswith("com.amazonaws.") and service in LISTS and id_ != LISTS[service]:
            del lists[id_]
            x.id = LISTS[service]
            lists[x.id] = x


@after("ec2", "DescribePrefixLists")
def prefix_lists(call):
    for x in call.answer["PrefixLists"]:
        service = x["PrefixListName"].rsplit(".", 1)[-1]
        x["Cidrs"] = RANGES.get(service, x.get("Cidrs") or [])
    wanted = [f["Values"] for f in call.params.get("Filters") or [] if f["Name"] == "prefix-list-name"]
    if wanted:
        call.answer["PrefixLists"] = [x for x in call.answer["PrefixLists"] if x["PrefixListName"] in wanted[0]]


@before("ec2", "DescribeManagedPrefixLists", "GetManagedPrefixListEntries")
def list_must_exist(call):
    p = call.params
    for id_ in p.get("PrefixListIds") or [p["PrefixListId"]] if p.get("PrefixListIds") or p.get("PrefixListId") else []:
        if id_ not in call.state().managed_prefix_lists:
            raise Refuse("InvalidPrefixListID.NotFound", f"The prefix list ({id_}) does not exist.")


@before("ec2", "ModifyManagedPrefixList")
def keep_name(call):
    """moto forgets the name and the size when a change does not repeat them."""
    x = call.state().managed_prefix_lists.get(call.params["PrefixListId"])
    if x is not None:
        shelf(call, "list names")[x.id] = (x.prefix_list_name, x.max_entries)


@after("ec2", "ModifyManagedPrefixList")
def name_again(call):
    x, p = call.state().managed_prefix_lists[call.params["PrefixListId"]], call.params
    name, size = shelf(call, "list names")[x.id]
    x.prefix_list_name = p.get("PrefixListName") or name
    x.max_entries = int(p.get("MaxEntries") or size)
    call.answer["PrefixList"].update(PrefixListName=x.prefix_list_name, MaxEntries=x.max_entries)


@after(
    "ec2",
    "CreateManagedPrefixList",
    "ModifyManagedPrefixList",
    "DeleteManagedPrefixList",
    "DescribeManagedPrefixLists",
)
def managed_lists(call):
    state = {
        "CreateManagedPrefixList": "create-in-progress",
        "ModifyManagedPrefixList": "modify-in-progress",
        "DeleteManagedPrefixList": "delete-in-progress",
    }.get(call.operation)
    for x in one_or_all(call, "PrefixList", "PrefixLists"):
        x["State"] = state or ("modify-complete" if (x.get("Version") or 1) > 1 else "create-complete")
        if call.operation == "DeleteManagedPrefixList":
            x.pop("Tags", None)
            call.state().managed_prefix_lists.pop(x["PrefixListId"], None)
        else:
            x.setdefault("Tags", [])


_card = NetworkInterface.__init__


def card(self, ec2_backend, subnet, private_ip_address, *args, **more):
    """moto gives the cards of gateways and endpoints an address of any network."""
    if isinstance(subnet, str):
        subnet = ec2_backend.get_subnet(subnet)
    if isinstance(private_ip_address, str) and private_ip_address and ":" not in private_ip_address:
        if ipaddress.ip_address(private_ip_address) not in ipaddress.ip_network(subnet.cidr_block):
            private_ip_address = random_private_ip(subnet.cidr_block)
    _card(self, ec2_backend, subnet, private_ip_address, *args, **more)


NetworkInterface.__init__ = card


# --- NAT gateways -----------------------------------------------------------------------------------------------------


@before("ec2", "CreateNatGateway")
def nat_can_be_made(call):
    p, ec2 = call.params, call.state()
    if (p.get("ConnectivityType") or "public") == "public" and not p.get("AllocationId"):
        raise Refuse(
            "MissingParameter",
            "The request must include the AllocationId parameter. Add the required parameter and retry the request.",
        )
    if p.get("AllocationId"):
        address = next((a for a in ec2.addresses if a.allocation_id == p["AllocationId"]), None)
        if address is None:
            raise Refuse("InvalidAllocationID.NotFound", f"The allocation ID '{p['AllocationId']}' does not exist")
        if address.association_id:
            raise Refuse(
                "Resource.AlreadyAssociated",
                f"resource {p['AllocationId']} is already associated with associate-id {address.association_id}",
            )


@before("ec2", "DeleteNatGateway")
def nat_goes(call):
    """Its card goes with it, and the address is free again."""
    ec2 = call.state()
    g = ec2.nat_gateways.get(call.params["NatGatewayId"])
    if g is None:
        raise Refuse("NatGatewayNotFound", f"The Nat Gateway {call.params['NatGatewayId']} was not found")
    shelf(call, "nat").setdefault(g.id, {"born": now()})["deleted"] = now()
    for a in g.address_set:
        if a.get("associationId"):
            ec2.disassociate_address(association_id=a["associationId"])
    ec2.enis.pop(g._eni.id, None)


@before("ec2", "DescribeNatGateways")
def nat_must_exist(call):
    for id_ in call.params.get("NatGatewayIds") or []:
        if id_ not in call.state().nat_gateways:
            raise Refuse("NatGatewayNotFound", f"NatGateway {id_} was not found")


@after("ec2", "CreateNatGateway", "DescribeNatGateways")
def nat(call):
    """It takes a while until the address belongs to the gateway."""
    ages, made = shelf(call, "nat"), call.operation == "CreateNatGateway"
    if made:
        ages[call.answer["NatGateway"]["NatGatewayId"]] = {"born": now()}
        same_token(call)
    for g in one_or_all(call, "NatGateway", "NatGateways"):
        own = call.state().nat_gateways[g["NatGatewayId"]]
        for a in g.get("NatGatewayAddresses") or []:
            a["PrivateIp"] = own.private_ip = own._eni.private_ip_address
        age = ages.get(g["NatGatewayId"], {"born": now()})
        ready = since(age["born"]) > WAIT
        g.update(AvailabilityMode="zonal", AttachedAppliances=[], CreateTime=age["born"])
        gone = age.get("deleted")
        g["State"] = ("deleted" if since(gone) > WAIT else "deleting") if gone else "available" if ready else "pending"
        for a in g.get("NatGatewayAddresses") or []:
            a.update(IsPrimary=True, Status="succeeded" if ready else "associating")
            if not ready:
                for k in ("NetworkInterfaceId", "PrivateIp", "PublicIp", "AssociationId"):
                    a.pop(k, None)
            for k in [k for k, v in a.items() if v in (None, "")]:
                del a[k]
        for k in ("DeleteTime", "FailureCode", "FailureMessage", "ProvisionedBandwidth"):
            g.pop(k, None)
        if age.get("deleted"):
            g["DeleteTime"] = age["deleted"]


# --- endpoints --------------------------------------------------------------------------------------------------------

EASY = '{\n  "Statement": [\n    {\n      "Action": "*",\n      "Effect": "Allow",\n      "Principal": "*",\n      "Resource": "*"\n    }\n  ]\n}'


@after("ec2", "ModifyVpcEndpoint")
def policy_again(call):
    """Back to the policy that allows everything."""
    if str(call.params.get("ResetPolicy", "")).lower() == "true":
        id_ = call.params["VpcEndpointId"]
        call.state().vpc_end_points[id_].policy_document = json.dumps(vpcs.VPCEndPoint.DEFAULT_POLICY)
        shelf(call, "endpoint").get(id_, {})["own"] = False


@after("ec2", "ModifyVpcEndpoint")
def cards_of_endpoint(call):
    """One card in each subnet, also when a subnet comes later. Then the endpoint is not ready for a moment."""
    p, ec2 = call.params, call.state()
    e = ec2.vpc_end_points[p["VpcEndpointId"]]
    if (e.vpc_endpoint_type or "").lower() != "interface" or not (p.get("AddSubnetIds") or p.get("RemoveSubnetIds")):
        return
    have = {ec2.enis[i].subnet.id: i for i in e.network_interface_ids if i in ec2.enis}
    for s in [s for s in have if s not in e.subnet_ids]:
        ec2.enis.pop(have.pop(s))
    for s in [s for s in e.subnet_ids if s not in have]:
        have[s] = ec2.create_network_interface(ec2.get_subnet(s), None).id
    e.network_interface_ids = [have[s] for s in e.subnet_ids]
    shelf(call, "endpoint").get(e.id, {})["born"] = now()


@after("ec2", "CreateVpcEndpoint", "DescribeVpcEndpoints", "ModifyVpcEndpoint")
def endpoints(call):
    seen = shelf(call, "endpoint")
    made = call.operation == "CreateVpcEndpoint"
    for e in one_or_all(call, "VpcEndpoint", "VpcEndpoints"):
        id_, inside = e["VpcEndpointId"], (e.get("VpcEndpointType") or "Gateway") == "Interface"
        x = seen.get(id_)
        if x is None:
            x = seen[id_] = {
                "born": now(),
                "word": "".join(random.choices(string.ascii_lowercase + string.digits, k=8)),
            }
            x["own"] = bool(call.params.get("PolicyDocument"))
            x["dns"] = (call.params.get("DnsOptions") or {}).get("DnsRecordIpType")
            x["ip"] = call.params.get("IpAddressType") or "ipv4"
        if call.params.get("PolicyDocument"):
            x["own"] = True
        wall = e.get("VpcEndpointType") == "GatewayLoadBalancer"
        ready, gone = not (inside or wall) or since(x["born"]) > WAIT, x.get("deleted")
        e.setdefault("VpcEndpointType", "Gateway")
        e.update(
            State="deleting" if gone else "available" if ready else "pending",
            IpAddressType=x["ip"],
            DnsOptions={"DnsRecordIpType": x["dns"] or ("ipv4" if inside else "service-defined")},
            RequesterManaged=False,
            OwnerId=ACCOUNT,
        )
        for k in ("RouteTableIds", "SubnetIds", "NetworkInterfaceIds", "DnsEntries", "Groups", "Tags"):
            e[k] = e.get(k) or []
        e["PrivateDnsEnabled"] = bool(e.get("PrivateDnsEnabled"))
        if inside and made and not call.params.get("SecurityGroupIds"):
            group = call.state().get_default_security_group(e["VpcId"])
            call.state().vpc_end_points[id_].security_group_ids = [group.id]
            e["Groups"] = deepcopy(call.state().vpc_end_points[id_].groups)
        if inside:
            e["DnsEntries"] = [] if gone else names(call, e, x["word"], ready)
            if made:
                e.pop("PolicyDocument", None)
            elif not x["own"]:
                e["PolicyDocument"] = EASY
            if gone and since(gone) > 1:  # the cards go first
                e.update(SubnetIds=[], NetworkInterfaceIds=[])
        if wall:  # it has a card, but no names, no groups and no policy
            own = call.state().vpc_end_points[id_]
            if made:
                cards_ = [
                    call.state().create_network_interface(call.state().get_subnet(s), None) for s in own.subnet_ids
                ]
                own.network_interface_ids = [c.id for c in cards_]
            for k in ("PolicyDocument", "RouteTableIds", "Groups", "DnsOptions", "PrivateDnsEnabled", "DnsEntries"):
                e.pop(k, None)
            e["NetworkInterfaceIds"] = list(own.network_interface_ids)
        if inside or wall or not made:
            e["ServiceRegion"] = call.region
    if made and not inside and not wall:  # AWS repeats it for gateways only
        same_token(call)


def link_names(call, own, word):
    """The names of an endpoint for a service of somebody else."""
    e = {
        "ServiceName": own.service_name,
        "SubnetIds": own.subnet_ids,
        "VpcEndpointId": own.id,
        "PrivateDnsEnabled": False,
    }
    return names(call, e, word, True)


def names(call, e, word, ready):
    """One name for the endpoint, one for each zone, and the usual name of the service if that was asked for."""
    service = e["ServiceName"].removeprefix(f"com.amazonaws.{call.region}.")
    if e["ServiceName"].startswith("com.amazonaws.vpce."):
        end = e["ServiceName"].removeprefix("com.amazonaws.vpce.") + ".vpce.amazonaws.com"
        end = f"{e['ServiceName'].split('.')[-1]}.{call.region}.vpce.amazonaws.com"
        usual = None
    else:
        end = f"{'.'.join(reversed(service.split('.')))}.{call.region}.vpce.amazonaws.com"
        usual = f"{'.'.join(reversed(service.split('.')))}.{call.region}.amazonaws.com"
    if not e["SubnetIds"]:
        return []
    zones_ = [call.state().get_subnet(s).availability_zone for s in e["SubnetIds"]]
    first = f"{e['VpcEndpointId']}-{word}"
    out = [{"DnsName": f"{first}.{end}", "HostedZoneId": "Z7HUB22UULQXV"}]
    out += [{"DnsName": f"{first}-{z}.{end}", "HostedZoneId": "Z7HUB22UULQXV"} for z in zones_]
    if e["PrivateDnsEnabled"] and usual:
        out.append({"DnsName": usual, "HostedZoneId": e["VpcEndpointId"][-12:].upper() if ready else "ZONEIDPENDING"})
    return out


@before("ec2", "DescribeVpcEndpoints")
def endpoint_must_exist(call):
    points = call.state().vpc_end_points
    for id_ in [i for i, e in points.items() if e.state == "deleted"]:
        inside, x = (
            points[id_].vpc_endpoint_type in ("Interface", "GatewayLoadBalancer"),
            shelf(call, "endpoint").get(id_, {}),
        )
        if not inside or since(x.setdefault("deleted", now())) > 2 * WAIT:
            del points[id_]
    for id_ in call.params.get("VpcEndpointIds") or []:
        if id_ not in call.state().vpc_end_points:
            raise Refuse("InvalidVpcEndpointId.NotFound", f"The Vpc Endpoint Id '{id_}' does not exist")


@after("ec2", "DeleteVpcEndpoints")
def endpoints_gone(call):
    call.answer["Unsuccessful"] = []
    for id_ in call.params["VpcEndpointIds"]:
        e = call.state().vpc_end_points.get(id_)
        if e is not None and e.vpc_endpoint_type == "GatewayLoadBalancer":
            for card in e.network_interface_ids:
                call.state().enis.pop(card, None)


# --- flow logs and network cards --------------------------------------------------------------------------------------

FLOW = (
    "${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${packets} ${bytes} "
    "${start} ${end} ${action} ${log-status}"
)


@after("ec2", "CreateFlowLogs", "DeleteFlowLogs")
def flow_logs_changed(call):
    call.answer["Unsuccessful"] = call.answer.get("Unsuccessful") or []
    same_token(call) if call.operation == "CreateFlowLogs" else None


@after("ec2", "CreateFlowLogs")
def flow_logs_in_bucket(call):
    """As for the logs of a WAF: AWS lets itself write into the bucket, and makes a folder at once."""
    from .webfirewall import open_bucket

    name = (call.params.get("LogDestination") or "").removeprefix("arn:aws:s3:::").split("/")[0]
    if call.params.get("LogDestinationType") == "s3" and name in backend("s3").buckets:
        open_bucket(call, name)


@after("ec2", "DescribeFlowLogs")
def flow_logs(call):
    for f in call.answer["FlowLogs"]:
        if (f.get("LogDestination") or "").count(":log-group:"):
            f["LogGroupName"] = f["LogDestination"].split(":log-group:")[1].removesuffix(":*")
        f["LogFormat"] = f.get("LogFormat") or FLOW
        if f.get("LogDestinationType") == "s3" and not f.get("DestinationOptions"):
            f["DestinationOptions"] = {
                "FileFormat": "plain-text",
                "HiveCompatiblePartitions": False,
                "PerHourPartition": False,
            }
        role_ok = not f.get("DeliverLogsPermissionArn") or trusts(
            f["DeliverLogsPermissionArn"], "vpc-flow-logs.amazonaws.com"
        )
        f["DeliverLogsStatus"] = "SUCCESS" if role_ok else "FAILED"
        if role_ok:
            f.pop("DeliverLogsErrorMessage", None)
        for k in [k for k, v in f.items() if v is None]:
            del f[k]


@after("ec2", "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress")
def rules_with_tags(call):
    tags = tags_asked(call)
    for r in call.answer.get("SecurityGroupRules") or []:
        if tags and not r.get("Tags"):
            r["Tags"] = tags
        if str(r.get("IpProtocol")) == "-1":
            r.update(FromPort=-1, ToPort=-1)


@after("ec2", "CreateNetworkInterface", "DescribeNetworkInterfaces")
def cards(call):
    """A card of an endpoint or a NAT gateway belongs to AWS."""
    ec2 = call.state()
    owner = {i: e for e in ec2.vpc_end_points.values() for i in e.network_interface_ids or []}
    nats = {g._eni.id: g for g in ec2.nat_gateways.values()}
    ids = {z.name: z.zone_id for z in ec2.describe_availability_zones()}
    for c in one_or_all(call, "NetworkInterface", "NetworkInterfaces"):
        id_, made = c["NetworkInterfaceId"], call.operation == "CreateNetworkInterface"
        c["Operator"] = {"Managed": False} if made else {"Managed": False, "HiddenByDefault": False}
        c["AvailabilityZoneId"] = ids.get(c.get("AvailabilityZone"))
        if not c.get("Association"):
            c.pop("Association", None)
        if made:
            c["Status"] = "pending"
        else:
            c.setdefault("PublicDnsName", "")
        if id_ in owner:
            e = owner[id_]
            c.update(Description=f"VPC Endpoint Interface {e.id}", InterfaceType="vpc_endpoint", Groups=e.groups)
            from .tcp import accepted

            if (e.vpc_endpoint_type or "") == "GatewayLoadBalancer":
                c.update(InterfaceType="gateway_load_balancer_endpoint", Groups=[], SourceDestCheck=False)
            if accepted(call, e) == "available":
                attached(call, c)
            else:  # the seller has not said yes
                c.update(InterfaceType="interface", RequesterManaged=True, Status="available")
        elif id_ in nats:
            c.update(Description=f"Interface for NAT Gateway {nats[id_].id}", InterfaceType="nat_gateway", Groups=[])
            c["SourceDestCheck"] = False
            attached(call, c)


@after("ec2", "DescribeNetworkInterfaces")
def cards_with_attachment(call):
    """Filters that moto does not know."""
    for f in call.params.get("Filters") or []:
        field = {"attachment.attachment-id": "AttachmentId", "attachment.status": "Status"}.get(f["Name"])
        if field:
            found = call.answer["NetworkInterfaces"]
            call.answer["NetworkInterfaces"] = [
                c for c in found if (c.get("Attachment") or {}).get(field) in f["Values"]
            ]


def attached(call, c):
    x = shelf(call, "attachment").setdefault(c["NetworkInterfaceId"], ec2_id("ela-attach"))
    c.update(RequesterManaged=True, Status="in-use")
    c["Attachment"] = {
        "AttachmentId": x,
        "DeleteOnTermination": False,
        "DeviceIndex": 1,
        "InstanceOwnerId": "amazon-aws",
        "Status": "attached",
    }


@after("ec2", "ModifyVpcPeeringConnectionOptions")
def options_of_peering(call):
    """AWS repeats only what was asked for."""
    for k in ("AccepterPeeringConnectionOptions", "RequesterPeeringConnectionOptions"):
        if k in call.answer:
            asked = call.params.get(k) or {}
            call.answer[k] = {a: str(b).lower() == "true" for a, b in asked.items()}
