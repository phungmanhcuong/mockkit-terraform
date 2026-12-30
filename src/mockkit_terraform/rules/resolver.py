"""Route 53 Resolver: endpoints, rules, the DNS firewall, the log of questions. And Cloud Map: names for services.

Compared with recordings of real AWS, except where a line says "from the documentation".
Of the refusals only those of things that do not exist (RSLVR, ResolverRuleAssociation) are in a recording. The words of
all others come from the documentation or moto and are not checked. "words not checked" marks those that were written here.
"""

import hashlib
import ipaddress
import itertools
import json
import secrets
import string
from datetime import datetime, timedelta, timezone

from ..layer import ACCOUNT, LOCKS, Refuse, backend, instead, now
from ..shelves import SHELVES, arn, by_key, deepcopy, page, pick, shelf, short_id, since, tagged, tidy, uid, untagged
from .names import change, find_zone, full, new_zone, remove_zone

R53R, MAP = "route53resolver", "servicediscovery"
BUILD, REMOVE = 2, 2  # seconds. On AWS an endpoint needs about 2 minutes
QUICK = 0.1


def stamp():
    return now().strftime("%Y-%m-%dT%H:%M:%S.%f") + f"{secrets.randbelow(1000):03d}Z"


def number():
    return f"1-{secrets.token_hex(4)}-{secrets.token_hex(12)}"


def trace(text):
    return f"[Trace id: {number()}] {text}"


def alive(call, kind):
    return tidy(shelf(call, kind), after=REMOVE)


def lost(text, end=True, code="ResourceNotFoundException"):
    return Refuse(code, f'{text} Trace Id: "{number()}"' if end else text)


def add(call, kind, x, path=None):
    """A new thing on its shelf."""
    x["tags"] = deepcopy(call.params.get("Tags") or [])
    if path:
        x["Arn"] = arn(call, f"{path}/{x['Id']}")
    shelf(call, kind)[x["Id"]] = x
    return x


def goes(x, first, words, then=None, after=None, lasts=BUILD):
    """A thing has one state for a moment, and then another one. Each has its words."""
    x.update(begun=now(), _first=(first, words), _then=(then or first, after), _lasts=lasts)
    return x


def remove(x, words):
    """It is still there for a moment."""
    if not x.get("deleted"):
        goes(x, "DELETING", words)
        x["_then"] = x["_first"]
        x["deleted"] = now()
        if "ModificationTime" in x:
            x["ModificationTime"] = stamp()
    return x


def shown(x):
    """What everybody may see of a thing."""
    out = {
        k: v for k, v in x.items() if k not in ("begun", "deleted", "tags", "policy") and k[0] != "_" and v is not None
    }
    if "_first" not in x:
        return out
    status, words = x["_first"] if since(x["begun"]) <= x["_lasts"] else x["_then"]
    return {**out, "Status": status, **({} if words is None else {"StatusMessage": words})}


def filtered(call, found, names):
    """Filters of a list. names: the words of a filter and the field of the answer."""
    for f in call.params.get("Filters") or []:
        field = names.get(f["Name"])
        if field is None:
            raise Refuse("InvalidParameterException", f"The filter '{f['Name']}' is invalid")
        found = [x for x in found if str(x.get(field)) in f["Values"]]
    return found


def listed(call, found, name, sizes=False):
    size = call.params.get("MaxResults")
    items, more = page(call, found, "MaxResults")
    return {name: items, **more, **({"MaxResults": size or 100} if sizes else {})}


def need_vpc(call, id_, code="InvalidParameterException"):
    if id_ not in backend("ec2", call.region).vpcs:
        raise Refuse(code, f"The vpc ID '{id_}' does not exist")


def once(call, kind, what):
    """The same request twice makes one thing."""
    if any(x["CreatorRequestId"] == call.params["CreatorRequestId"] for x in alive(call, kind).values()):
        text = f"{what} with creator request ID '{call.params['CreatorRequestId']}' already exists"
        raise Refuse("ResourceExistsException", text)


# --- endpoints --------------------------------------------------------------------------------------------------------


def find_endpoint(call, id_=None):
    id_ = id_ or call.params["ResolverEndpointId"]
    x = alive(call, "endpoint").get(id_)
    if x is None:
        raise lost(f'[RSLVR-00501] Resolver endpoint with ID "{id_}" does not exist.', False)
    return x


def shown_endpoint(x):
    return {**shown(x), "IpAddressCount": len(x["_addresses"]) or x["_count"]}


def works(x, first, words):
    return goes(x, first, trace(words), "OPERATIONAL", "This Resolver Endpoint is operational.")


def add_address(call, x, wanted):
    """An address in a subnet, with a network interface like all others."""
    ec2 = backend("ec2", call.region)
    subnet = next((s[wanted["SubnetId"]] for s in ec2.subnets.values() if wanted["SubnetId"] in s), None)
    if subnet is None:
        raise Refuse("InvalidParameterException", f"The subnet ID '{wanted['SubnetId']}' does not exist")
    if x["HostVPCId"] not in (None, subnet.vpc_id):
        raise Refuse("InvalidRequestException", "All subnets must be in the same VPC.")  # words not checked
    ip = wanted.get("Ip")
    if ip and ipaddress.ip_address(ip) not in ipaddress.ip_network(subnet.cidr_block):
        text = f"IP address '{ip}' is either not in subnet '{wanted['SubnetId']}' CIDR range or is reserved"
        raise Refuse("InvalidRequestException", text)
    if any(a["Ip"] == ip and a["SubnetId"] == wanted["SubnetId"] for a in x["_addresses"]):
        text = f"The IP address '{ip}' in subnet '{wanted['SubnetId']}' is already in use"
        raise Refuse("ResourceExistsException", text)
    x["HostVPCId"] = subnet.vpc_id
    id_ = "rni-" + short_id()
    card = ec2.create_network_interface(
        subnet, ip, group_ids=x["SecurityGroupIds"], description=f"Route 53 Resolver: {x['Id']}:{id_}"
    )
    address = {
        "IpId": id_,
        "SubnetId": subnet.id,
        "Ip": card.private_ip_address,
        "Ipv6": wanted.get("Ipv6"),
        "CreationTime": stamp(),
        "ModificationTime": stamp(),
        "_card": card.id,
    }
    goes(address, "CREATING", "This IP address is being created.", "ATTACHED", "This IP address is operational.")
    x["_addresses"].append(address)


def drop_address(call, x, address):
    x["_addresses"].remove(address)
    try:
        backend("ec2", call.region).delete_network_interface(address["_card"])
    except Exception:
        pass  # somebody has removed it already


@instead(R53R, "CreateResolverEndpoint")
def create_endpoint(call):
    p = call.params
    once(call, "endpoint", "Resolver endpoint")
    if len(p["IpAddresses"]) < 2:
        text = "Resolver endpoint needs to have at least 2 IP addresses"  # words not checked
        raise Refuse("InvalidRequestException", text)
    groups = [g for by_vpc in backend("ec2", call.region).groups.values() for g in by_vpc]
    for g in p["SecurityGroupIds"]:
        if g not in groups:
            raise Refuse("InvalidParameterException", f"The security group '{g}' does not exist")
    x = {
        "Id": f"rslvr-{'in' if p['Direction'].startswith('INBOUND') else 'out'}-{short_id()}",
        **pick(p, "CreatorRequestId", "Name", "SecurityGroupIds", "Direction", "OutpostArn", "PreferredInstanceType"),
        "HostVPCId": None,
        "ResolverEndpointType": p.get("ResolverEndpointType") or "IPV4",
        "Protocols": p.get("Protocols") or ["Do53"],
        **{k: bool(p.get(k)) for k in FLAGS},
        "CreationTime": stamp(),
        "ModificationTime": stamp(),
        "_addresses": [],
        "_count": len(p["IpAddresses"]),
    }
    for wanted in p["IpAddresses"]:
        add_address(call, x, wanted)
    works(add(call, "endpoint", x, "resolver-endpoint"), "CREATING", "Creating the Resolver Endpoint")
    return {"ResolverEndpoint": shown_endpoint(x)}


FLAGS = ("RniEnhancedMetricsEnabled", "TargetNameServerMetricsEnabled", "Ipv6InternetAccessEnabled")


@instead(R53R, "GetResolverEndpoint")
def get_endpoint(call):
    return {"ResolverEndpoint": shown_endpoint(find_endpoint(call))}


@instead(R53R, "ListResolverEndpoints")
def list_endpoints(call):
    names = {
        "CreatorRequestId": "CreatorRequestId",
        "Direction": "Direction",
        "DIRECTION": "Direction",
        "HostVPCId": "HostVPCId",
        "HOST_VPC_ID": "HostVPCId",
        "IpAddressCount": "IpAddressCount",
        "Name": "Name",
        "NAME": "Name",
        "Status": "Status",
        "STATUS": "Status",
    }
    groups = [f["Values"] for f in call.params.get("Filters") or [] if f["Name"].startswith("SecurityGroupId")]
    call.params["Filters"] = [
        f for f in call.params.get("Filters") or [] if not f["Name"].startswith("SecurityGroupId")
    ]
    found = [shown_endpoint(x) for x in alive(call, "endpoint").values()]
    found = [x for x in found if all(set(g) & set(x["SecurityGroupIds"]) for g in groups)]
    return listed(call, filtered(call, found, names), "ResolverEndpoints", True)


@instead(R53R, "UpdateResolverEndpoint")
def update_endpoint(call):
    x, p = find_endpoint(call), call.params
    x.update(pick(p, "Name", "ResolverEndpointType", "Protocols", *FLAGS))
    x["ModificationTime"] = stamp()
    works(x, "UPDATING", "Updating the Resolver Endpoint")
    for u in p.get("UpdateIpAddresses") or []:
        for a in x["_addresses"]:
            if a["IpId"] == u["IpId"]:
                a["Ipv6"] = u["Ipv6"]
    return {"ResolverEndpoint": shown_endpoint(x)}


@instead(R53R, "DeleteResolverEndpoint")
def delete_endpoint(call):
    x = find_endpoint(call)
    rules = [r["Id"] for r in alive(call, "rule").values() if r.get("ResolverEndpointId") == x["Id"]]
    if rules:
        text = (
            "Cannot delete resolver endpoint unless its related resolver rules are deleted.  The following rules still "
        )
        text += f"exist for this resolver endpoint:  {','.join(rules)}"
        raise Refuse("InvalidRequestException", text)
    for a in list(x["_addresses"]):
        drop_address(call, x, a)
    return {"ResolverEndpoint": shown_endpoint(remove(x, trace("Deleting ResolverEndpoint.")))}


@instead(R53R, "ListResolverEndpointIpAddresses")
def list_addresses(call):
    return listed(call, [shown(a) for a in find_endpoint(call)["_addresses"]], "IpAddresses", True)


@instead(R53R, "AssociateResolverEndpointIpAddress")
def associate_address(call):
    x = find_endpoint(call)
    add_address(call, x, call.params["IpAddress"])
    x.update(ModificationTime=stamp(), _count=len(x["_addresses"]))
    works(x, "UPDATING", "Updating the Resolver Endpoint")
    return {"ResolverEndpoint": shown_endpoint(x)}


@instead(R53R, "DisassociateResolverEndpointIpAddress")
def disassociate_address(call):
    x, wanted = find_endpoint(call), call.params["IpAddress"]
    keys = [k for k in ("IpId", "SubnetId", "Ip") if wanted.get(k)]
    a = next((a for a in x["_addresses"] if all(a[k] == wanted[k] for k in keys)), None)
    if a is None:
        raise lost("The IP address does not belong to this Resolver endpoint.")  # words not checked
    if len(x["_addresses"]) <= 2:
        text = "Resolver endpoint needs to have at least 2 IP addresses"  # words not checked
        raise Refuse("InvalidRequestException", text)
    drop_address(call, x, a)
    x.update(ModificationTime=stamp(), _count=len(x["_addresses"]))
    works(x, "UPDATING", "Updating the Resolver Endpoint")
    return {"ResolverEndpoint": shown_endpoint(x)}


# --- rules ------------------------------------------------------------------------------------------------------------

INTERNET = "rslvr-autodefined-rr-internet-resolver"


def internet_rule(call):  # from the documentation: every account has it
    return {
        "Id": INTERNET,
        "CreatorRequestId": "",
        "Arn": f"arn:aws:route53resolver:{call.region}::autodefined-rule/{INTERNET}",
        "DomainName": ".",
        "Status": "COMPLETE",
        "StatusMessage": "",
        "RuleType": "RECURSIVE",
        "Name": "Internet Resolver",
        "OwnerId": "Route 53 Resolver",
        "ShareStatus": "NOT_SHARED",
    }


def find_rule(call, id_=None):
    id_ = id_ or call.params["ResolverRuleId"]
    x = alive(call, "rule").get(id_)
    if x is None:
        raise lost(f'[RSLVR-00703] Resolver rule with ID "{id_}" does not exist.', False)
    return x


def targets(call, p, kind):
    """The name servers of a rule, and the endpoint that asks them."""
    ips = [{**t, "Port": t.get("Port") or 53} for t in p.get("TargetIps") or []]
    for t in ips:
        try:
            ipaddress.ip_address(t.get("Ip") or t.get("Ipv6"))
        except ValueError:
            raise Refuse("InvalidParameterException", f"Invalid IP address: '{t.get('Ip')}'") from None
        t.setdefault("Protocol", "Do53")
    if p.get("ResolverEndpointId"):
        if find_endpoint(call, p["ResolverEndpointId"])["Direction"] != "OUTBOUND":
            text = "Resolver rules can only be associated with outbound endpoints."  # words not checked
            raise Refuse("InvalidRequestException", text)
    if kind == "FORWARD" and "ResolverEndpointId" in p and not ips:
        raise Refuse("InvalidRequestException", "Resolver rule of type FORWARD needs target IPs.")  # words not checked
    return ips


@instead(R53R, "CreateResolverRule")
def create_rule(call):
    p = call.params
    once(call, "rule", "Resolver rule")
    x = {
        "Id": "rslvr-rr-" + short_id(),
        **pick(p, "CreatorRequestId", "Name", "RuleType", "ResolverEndpointId", "DelegationRecord"),
        "DomainName": full(p["DomainName"]) if p.get("DomainName") else None,
        "OwnerId": ACCOUNT,
        "ShareStatus": "NOT_SHARED",
        "CreationTime": stamp(),
        "ModificationTime": stamp(),
    }
    if ips := targets(call, p, p["RuleType"]):
        x["TargetIps"] = ips
    words = trace("Successfully created Resolver Rule.")
    goes(add(call, "rule", x, "resolver-rule"), "COMPLETE", words, "COMPLETE", words)
    return {"ResolverRule": shown(x)}


@instead(R53R, "GetResolverRule")
def get_rule(call):
    if call.params["ResolverRuleId"] == INTERNET:
        return {"ResolverRule": internet_rule(call)}
    return {"ResolverRule": shown(find_rule(call))}


RULE_FILTERS = {
    "CreatorRequestId": "CreatorRequestId",
    "DomainName": "DomainName",
    "DOMAIN_NAME": "DomainName",
    "Name": "Name",
    "NAME": "Name",
    "ResolverEndpointId": "ResolverEndpointId",
    "RESOLVER_ENDPOINT_ID": "ResolverEndpointId",
    "Status": "Status",
    "STATUS": "Status",
    "Type": "RuleType",
    "TYPE": "RuleType",
}


@instead(R53R, "ListResolverRules")
def list_rules(call):
    found = [internet_rule(call), *(shown(x) for x in alive(call, "rule").values())]
    return listed(call, filtered(call, found, RULE_FILTERS), "ResolverRules", True)


@instead(R53R, "UpdateResolverRule")
def update_rule(call):  # from the documentation
    x, new = find_rule(call), call.params["Config"]
    ips = targets(call, new, None)
    x.update(pick(new, "Name", "ResolverEndpointId"), ModificationTime=stamp())
    if ips:
        x["TargetIps"] = ips
    goes(x, "UPDATING", trace("Updating the Resolver Rule."), "COMPLETE", trace("Successfully updated Resolver Rule."))
    return {"ResolverRule": shown(x)}


@instead(R53R, "DeleteResolverRule")
def delete_rule(call):
    x = find_rule(call)
    vpcs = [a["VPCId"] for a in alive(call, "rule-association").values() if a["ResolverRuleId"] == x["Id"]]
    if vpcs:
        text = "Please disassociate this resolver rule from VPC first before deleting"
        raise Refuse("ResourceInUseException", text)
    del shelf(call, "rule")[x["Id"]]  # nobody sees it after this answer
    return {"ResolverRule": shown(remove(x, trace("Deleting Resolver Rule.")))}


@instead(R53R, "AssociateResolverRule")
def associate_rule(call):
    p = call.params
    need_vpc(call, p["VPCId"])
    rule = find_rule(call)
    for a in alive(call, "rule-association").values():
        if a["VPCId"] == p["VPCId"] and find_rule(call, a["ResolverRuleId"]).get("DomainName") == rule.get(
            "DomainName"
        ):
            text = "Cannot associate rules with same domain name with same VPC. Conflict with resolver rule"
            raise Refuse("InvalidRequestException", f"{text} '{a['ResolverRuleId']}'")
    x = {"Id": "rslvr-rrassoc-" + short_id(), **pick(p, "ResolverRuleId", "Name", "VPCId")}
    goes(add(call, "rule-association", x), "CREATING", trace("Creating the association."), "COMPLETE", "")
    return {"ResolverRuleAssociation": shown(x)}


@instead(R53R, "GetResolverRuleAssociation")
def get_rule_association(call):
    id_ = call.params["ResolverRuleAssociationId"]
    x = alive(call, "rule-association").get(id_)
    if x is None:
        raise lost(f'ResolverRuleAssociation "{id_}" does not Exist.', False)
    return {"ResolverRuleAssociation": shown(x)}


@instead(R53R, "ListResolverRuleAssociations")
def list_rule_associations(call):
    names = {"ResolverRuleId": "ResolverRuleId", "RESOLVER_RULE_ID": "ResolverRuleId", "Name": "Name", "NAME": "Name"}
    names.update(Status="Status", STATUS="Status", VPCId="VPCId", VPC_ID="VPCId")
    found = [shown(x) for x in alive(call, "rule-association").values()]
    return listed(call, filtered(call, found, names), "ResolverRuleAssociations", True)


@instead(R53R, "DisassociateResolverRule")
def disassociate_rule(call):
    p = call.params
    for x in alive(call, "rule-association").values():
        if (x["ResolverRuleId"], x["VPCId"]) == (p["ResolverRuleId"], p["VPCId"]) and not x.get("deleted"):
            return {"ResolverRuleAssociation": shown(remove(x, trace("Deleting Association")))}
    text = (
        f"Resolver Rule Association between Resolver Rule '{p['ResolverRuleId']}' and VPC '{p['VPCId']}' does not exist"
    )
    raise lost(text, False)  # words not checked


# --- the log of questions ---------------------------------------------------------------------------------------------


def find_config(call):
    id_ = call.params["ResolverQueryLogConfigId"]
    x = alive(call, "log").get(id_)
    if x is None:
        raise lost("[RSLVR-01601] The specified query logging configuration doesn't exist.")
    return x


def log_users(call, x):
    return [
        a
        for a in alive(call, "log-association").values()
        if a["ResolverQueryLogConfigId"] == x["Id"] and not a.get("deleted")
    ]


def shown_config(call, x):
    return {**shown(x), "AssociationCount": len(log_users(call, x))}


@instead(R53R, "CreateResolverQueryLogConfig")
def create_config(call):
    p = call.params
    once(call, "log", "Resolver query log config")
    check_destination(call, p["DestinationArn"])
    x = {
        "Id": "rqlc-" + short_id(16),
        **pick(p, "Name", "DestinationArn", "CreatorRequestId"),
        "OwnerId": ACCOUNT,
        "ShareStatus": "NOT_SHARED",
        "CreationTime": stamp(),
    }
    goes(add(call, "log", x, "resolver-query-log-config"), "CREATING", None, "CREATED", None, QUICK)
    return {"ResolverQueryLogConfig": shown_config(call, x)}


def check_destination(call, target):
    parts = (target.split(":", 5) + [""] * 6)[:6]
    there = parts[2] in ("logs", "s3", "firehose")
    if parts[2] == "logs":
        there = parts[5].removeprefix("log-group:").removesuffix(":*") in backend("logs", parts[3]).groups
    if parts[2] == "s3":
        there = parts[5].split("/")[0] in backend("s3").buckets
    if parts[2] == "firehose":
        there = parts[5].split("/")[-1] in backend("firehose", parts[3]).delivery_streams
    if not there:
        raise Refuse("ResourceNotFoundException", f"The destination '{target}' does not exist.")  # words not checked


@instead(R53R, "GetResolverQueryLogConfig")
def get_config(call):
    return {"ResolverQueryLogConfig": shown_config(call, find_config(call))}


def counted(call, found, name, names):
    good = filtered(call, found, names)
    if call.params.get("SortBy"):
        good.sort(key=lambda x: str(x.get(call.params["SortBy"])), reverse=call.params.get("SortOrder") == "DESCENDING")
    return {**listed(call, good, name), "TotalCount": len(found), "TotalFilteredCount": len(good)}


@instead(R53R, "ListResolverQueryLogConfigs")
def list_configs(call):
    fields = ("Arn", "AssociationCount", "CreationTime", "CreatorRequestId", "DestinationArn", "Id", "Name", "OwnerId")
    names = {"Destination": "DestinationArn", **{k: k for k in (*fields, "ShareStatus", "Status")}}
    found = [shown_config(call, x) for x in alive(call, "log").values()]
    return counted(call, found, "ResolverQueryLogConfigs", names)


@instead(R53R, "DeleteResolverQueryLogConfig")
def delete_config(call):
    x = find_config(call)
    if log_users(call, x):
        text = "Cannot delete a query log config that is associated with a VPC. Disassociate it first."  # words not checked
        raise Refuse("InvalidRequestException", text)
    del shelf(call, "log")[x["Id"]]
    return {"ResolverQueryLogConfig": shown_config(call, remove(x, None))}


def shown_log_association(x):
    return {**shown(x), "Error": "NONE", "ErrorMessage": ""}


@instead(R53R, "AssociateResolverQueryLogConfig")
def associate_config(call):
    p, config = call.params, find_config(call)
    need_vpc(call, p["ResourceId"])
    if any(a["ResourceId"] == p["ResourceId"] for a in log_users(call, config)):
        text = f"Resolver query log config '{config['Id']}' is already associated with VPC '{p['ResourceId']}'"
        raise Refuse("ResourceExistsException", text)
    x = {"Id": "rqlca-" + short_id(16), **pick(p, "ResolverQueryLogConfigId", "ResourceId")}
    x["CreationTime"] = stamp()
    goes(add(call, "log-association", x), "CREATING", None, "ACTIVE")
    return {"ResolverQueryLogConfigAssociation": shown_log_association(x)}


@instead(R53R, "GetResolverQueryLogConfigAssociation")
def get_config_association(call):
    id_ = call.params["ResolverQueryLogConfigAssociationId"]
    x = alive(call, "log-association").get(id_)
    if x is None:
        raise lost("[RSLVR-01602] The specified query logging configuration association doesn't exist.")
    return {"ResolverQueryLogConfigAssociation": shown_log_association(x)}


@instead(R53R, "ListResolverQueryLogConfigAssociations")
def list_config_associations(call):
    names = {k: k for k in ("CreationTime", "Error", "Id", "ResolverQueryLogConfigId", "ResourceId", "Status")}
    found = [shown_log_association(x) for x in alive(call, "log-association").values()]
    return counted(call, found, "ResolverQueryLogConfigAssociations", names)


@instead(R53R, "DisassociateResolverQueryLogConfig")
def disassociate_config(call):
    for x in log_users(call, find_config(call)):
        if x["ResourceId"] == call.params["ResourceId"]:
            return {"ResolverQueryLogConfigAssociation": shown_log_association(remove(x, None))}
    raise lost("The query log config is not associated with this VPC.")  # words not checked


# --- DNS firewall: lists of names -------------------------------------------------------------------------------------

MANAGED = {  # from the documentation: the lists of AWS, in every region
    "AWSManagedDomainsMalwareDomainList": "malware",
    "AWSManagedDomainsBotnetCommandandControl": "botnet",
    "AWSManagedDomainsAggregateThreatList": "aggregate",
    "AWSManagedDomainsAmazonGuardDutyThreatList": "guardduty",
}


def unknown(id_):
    return lost(f'[RSLVR-02025] Can\u2019t find the resource with ID "{id_}".')


def lists(call):
    if not shelf(call, "list"):
        for name in MANAGED:
            x = {"Id": "rslvr-fdl-" + short_id(16), "Name": name, "ManagedOwnerName": "Route 53 Resolver DNS Firewall"}
            x.update(CreatorRequestId="", CreationTime=stamp(), ModificationTime=stamp(), ManagedListType="THREAT")
            x.update(_domains=[], tags=[])
            goes(x, "COMPLETE", "Created Firewall Domain List", None, "Created Firewall Domain List")
            x["Arn"] = f"arn:aws:route53resolver:{call.region}:{ACCOUNT}:firewall-domain-list/{x['Id']}"
            shelf(call, "list")[x["Id"]] = x
    return alive(call, "list")


def find_list(call, id_=None):
    id_ = id_ or call.params["FirewallDomainListId"]
    x = lists(call).get(id_)
    if x is None:
        raise unknown(id_)
    return x


def shown_list(x):
    return {**shown(x), "DomainCount": len(x["_domains"])}


@instead(R53R, "CreateFirewallDomainList")
def create_list(call):
    lists(call)
    x = {
        "Id": "rslvr-fdl-" + short_id(16),
        **pick(call.params, "Name", "CreatorRequestId"),
        "CreationTime": stamp(),
        "ModificationTime": stamp(),
        "_domains": [],
    }
    words = "Created Firewall Domain List"
    goes(add(call, "list", x, "firewall-domain-list"), "COMPLETE", words, None, words)
    return {"FirewallDomainList": shown_list(x)}


@instead(R53R, "GetFirewallDomainList")
def get_list(call):
    return {"FirewallDomainList": shown_list(find_list(call))}


@instead(R53R, "ListFirewallDomainLists")
def list_lists(call):
    fields = ("Id", "Arn", "Name", "CreatorRequestId", "ManagedOwnerName", "ManagedListType")
    return listed(call, [pick(x, *fields) for x in lists(call).values()], "FirewallDomainLists")


def own_list(call):
    x = find_list(call)
    if x.get("ManagedOwnerName"):
        raise Refuse("AccessDeniedException", "You cannot change a managed domain list.", 400)  # words not checked
    return x


@instead(R53R, "UpdateFirewallDomains")
def update_domains(call):
    x, p = own_list(call), call.params
    names = list(dict.fromkeys(d.lower().rstrip(".") + "." for d in p["Domains"]))
    if p["Operation"] == "REPLACE":
        x["_domains"] = names
    elif p["Operation"] == "ADD":
        x["_domains"] += [d for d in names if d not in x["_domains"]]
    else:
        x["_domains"] = [d for d in x["_domains"] if d not in names]
    before = pick(shown_list(x), "Id", "Name", "Status", "StatusMessage")  # the work starts after the answer
    x["ModificationTime"] = stamp()
    goes(x, "UPDATING", "Updating the Firewall Domain List", "COMPLETE", "Finished domain list update")
    return before


@instead(R53R, "ImportFirewallDomains")
def import_domains(call):  # from the documentation
    x, url = own_list(call), call.params["DomainFileUrl"]
    bucket, _, key = url.removeprefix("s3://").partition("/")
    try:
        text = backend("s3").buckets[bucket].keys[key].value.decode()
    except KeyError:
        raise Refuse("ValidationException", f"The file '{url}' does not exist.") from None  # words not checked
    x["_domains"] = list(dict.fromkeys(d.strip().lower().rstrip(".") + "." for d in text.splitlines() if d.strip()))
    x["ModificationTime"] = stamp()
    goes(x, "IMPORTING", "Importing domains", "COMPLETE", "Finished domain list update")
    return pick(shown_list(x), "Id", "Name", "Status", "StatusMessage")


@instead(R53R, "ListFirewallDomains")
def list_domains(call):
    return listed(call, sorted(find_list(call)["_domains"]), "Domains")


@instead(R53R, "DeleteFirewallDomainList")
def delete_list(call):
    x = own_list(call)
    if any(r.get("FirewallDomainListId") == x["Id"] for g in groups(call).values() for r in g["_rules"]):
        text = "Cannot delete a firewall domain list that is used by a firewall rule."  # words not checked
        raise Refuse("ConflictException", text)
    return {"FirewallDomainList": shown_list(remove(x, "Deleting the Firewall Domain List"))}


# --- DNS firewall: groups of rules ------------------------------------------------------------------------------------


def groups(call):
    return alive(call, "group")


def find_group(call, id_=None):
    id_ = id_ or call.params["FirewallRuleGroupId"]
    x = groups(call).get(id_)
    if x is None:
        raise unknown(id_)
    return x


def shown_group(x):
    return {**shown(x), "RuleCount": len(x["_rules"])}


@instead(R53R, "CreateFirewallRuleGroup")
def create_group(call):
    x = {
        "Id": "rslvr-frg-" + short_id(16),
        **pick(call.params, "Name", "CreatorRequestId"),
        "OwnerId": ACCOUNT,
        "ShareStatus": "NOT_SHARED",
        "CreationTime": stamp(),
        "ModificationTime": stamp(),
        "_rules": [],
    }
    words = "Created Firewall Rule Group"
    goes(add(call, "group", x, "firewall-rule-group"), "COMPLETE", words, None, words)
    return {"FirewallRuleGroup": shown_group(x)}


@instead(R53R, "GetFirewallRuleGroup")
def get_group(call):
    return {"FirewallRuleGroup": shown_group(find_group(call))}


@instead(R53R, "ListFirewallRuleGroups")
def list_groups(call):
    fields = ("Id", "Arn", "Name", "OwnerId", "CreatorRequestId", "ShareStatus")
    return listed(call, [pick(x, *fields) for x in groups(call).values()], "FirewallRuleGroups")


@instead(R53R, "DeleteFirewallRuleGroup")
def delete_group(call):
    x = find_group(call)
    if any(a["FirewallRuleGroupId"] == x["Id"] for a in alive(call, "group-association").values()):
        text = "Cannot delete a firewall rule group that is associated with a VPC."  # words not checked
        raise Refuse("ConflictException", text)
    if x["_rules"]:
        text = "Cannot delete a firewall rule group that has rules."  # words not checked
        raise Refuse("ConflictException", text)
    out = shown_group(x)  # AWS answers with the state before
    del shelf(call, "group")[x["Id"]]
    return {"FirewallRuleGroup": out}


RULE = (
    "FirewallRuleGroupId FirewallDomainListId Name Priority Action BlockResponse BlockOverrideDomain BlockOverrideDnsType "
    "BlockOverrideTtl CreatorRequestId FirewallDomainRedirectionAction Qtype DnsThreatProtection ConfidenceThreshold "
    "FirewallRuleType"
).split()


def check_rule(call, group, r, old=None):
    """The words of a rule must fit together, and its number is free."""
    if r.get("FirewallDomainListId"):
        find_list(call, r["FirewallDomainListId"])
    wrong = None
    if r["Action"] == "BLOCK" and not r.get("BlockResponse"):
        wrong = "BlockResponse is required when the action is BLOCK."
    elif r["Action"] != "BLOCK" and r.get("BlockResponse"):
        wrong = "BlockResponse is only allowed when the action is BLOCK."
    elif r.get("BlockResponse") == "OVERRIDE" and not r.get("BlockOverrideDomain"):
        wrong = "BlockOverrideDomain is required when the block response is OVERRIDE."
    elif not (r.get("FirewallDomainListId") or r.get("DnsThreatProtection") or r.get("FirewallRuleType")):
        wrong = "A rule needs a domain list or a kind of threat."
    elif any(o is not old and o["Priority"] == r["Priority"] for o in group["_rules"]):
        wrong = f"The priority {r['Priority']} is already used in this rule group."
    elif old is None and r.get("FirewallDomainListId") and rule_of(group, r):
        wrong = "This rule group has already a rule for this domain list."
    if wrong:
        raise Refuse("ValidationException", wrong)  # words not checked


def rule_of(group, p):
    """A rule has no name of its own: it is the one for this list, or for this kind of threat."""
    for r in group["_rules"]:
        if p.get("FirewallThreatProtectionId"):
            if r.get("FirewallThreatProtectionId") == p["FirewallThreatProtectionId"]:
                return r
        elif p.get("FirewallDomainListId") and r.get("FirewallDomainListId") == p["FirewallDomainListId"]:
            if p.get("Qtype") == r.get("Qtype"):
                return r
    return None


def need_rule(call, p):
    group = find_group(call, p["FirewallRuleGroupId"])
    r = rule_of(group, p)
    if r is None:
        raise unknown(p.get("FirewallThreatProtectionId") or p.get("FirewallDomainListId"))  # words not checked
    return group, r


def make_rule(call, p):
    group = find_group(call, p["FirewallRuleGroupId"])
    r = {**pick(p, *RULE), "CreationTime": stamp(), "ModificationTime": stamp()}
    check_rule(call, group, r)
    r.setdefault("FirewallDomainRedirectionAction", "INSPECT_REDIRECTION_DOMAIN")
    if not r.get("FirewallDomainListId"):
        r["FirewallThreatProtectionId"] = "rslvr-ftp-" + short_id(16)
    group["_rules"].append(r)
    updated(group)
    return r


def updated(group):
    group["ModificationTime"], words = stamp(), "Finished rule group update"
    goes(group, "COMPLETE", words, None, words)


def change_rule(call, p):
    group, r = need_rule(call, p)
    new = {**r, **pick(p, *RULE)}
    if new["Action"] != "BLOCK" and "BlockResponse" not in p:
        new.pop("BlockResponse", None)
    if new.get("BlockResponse") != "OVERRIDE":
        for k in ("BlockOverrideDomain", "BlockOverrideDnsType", "BlockOverrideTtl"):
            new.pop(k, None)
    check_rule(call, group, new, r)
    r.clear()
    r.update(new, ModificationTime=stamp())
    updated(group)
    return r


def remove_rule(call, p):
    group, r = need_rule(call, p)
    group["_rules"].remove(r)
    updated(group)
    return r


@instead(R53R, "CreateFirewallRule")
def create_firewall_rule(call):
    return {"FirewallRule": make_rule(call, call.params)}


@instead(R53R, "UpdateFirewallRule")
def update_firewall_rule(call):
    return {"FirewallRule": change_rule(call, call.params)}


@instead(R53R, "DeleteFirewallRule")
def delete_firewall_rule(call):
    return {"FirewallRule": remove_rule(call, call.params)}


@instead(R53R, "BatchCreateFirewallRule", "BatchUpdateFirewallRule", "BatchDeleteFirewallRule")
def many_rules(call):  # from the documentation
    verb = call.operation[5:11]
    work = {"Create": make_rule, "Update": change_rule, "Delete": remove_rule}[verb]
    good, bad = [], []
    for entry in call.params[verb + "FirewallRuleEntries"]:
        try:
            good.append(work(call, entry))
        except Refuse as e:
            bad.append({"FirewallRule": entry, "Code": e.code, "Message": e.message})
    return {verb + "dFirewallRules": good, verb + "Errors": bad}


@instead(R53R, "ListFirewallRules")
def list_firewall_rules(call):
    p = call.params
    found = sorted(find_group(call)["_rules"], key=lambda r: r["Priority"])
    found = [r for r in found if all(p.get(k) in (None, r[k]) for k in ("Priority", "Action"))]
    return listed(call, found, "FirewallRules")


LINKED = "Finished rule group association update"


def find_group_association(call):
    id_ = call.params["FirewallRuleGroupAssociationId"]
    x = alive(call, "group-association").get(id_)
    if x is None:
        raise unknown(id_)
    return x


def free_place(call, vpc, priority, own=None):
    for a in alive(call, "group-association").values():
        if a is not own and (a["VpcId"], a["Priority"]) == (vpc, priority):
            text = f"The priority {priority} is already used by another association of the VPC '{vpc}'."  # words not checked
            raise Refuse("ConflictException", text)


@instead(R53R, "AssociateFirewallRuleGroup")
def associate_group(call):
    p = call.params
    find_group(call)
    need_vpc(call, p["VpcId"], "ResourceNotFoundException")
    for a in alive(call, "group-association").values():
        if (a["VpcId"], a["FirewallRuleGroupId"]) == (p["VpcId"], p["FirewallRuleGroupId"]):
            text = "The firewall rule group is already associated with this VPC."  # words not checked
            raise Refuse("ConflictException", text)
    free_place(call, p["VpcId"], p["Priority"])
    x = {
        "Id": "rslvr-frgassoc-" + short_id(16),
        **pick(p, "FirewallRuleGroupId", "VpcId", "Name", "Priority", "CreatorRequestId"),
        "MutationProtection": p.get("MutationProtection") or "DISABLED",
        "CreationTime": stamp(),
        "ModificationTime": stamp(),
    }
    add(call, "group-association", x, "firewall-rule-group-association")
    goes(x, "UPDATING", "Creating Firewall Rule Group Association", "COMPLETE", LINKED)
    return {"FirewallRuleGroupAssociation": shown(x)}


@instead(R53R, "GetFirewallRuleGroupAssociation")
def get_group_association(call):
    return {"FirewallRuleGroupAssociation": shown(find_group_association(call))}


@instead(R53R, "ListFirewallRuleGroupAssociations")
def list_group_associations(call):
    p, found = call.params, [shown(x) for x in alive(call, "group-association").values()]
    fields = ("FirewallRuleGroupId", "VpcId", "Priority", "Status")
    found = [x for x in found if all(p.get(k) in (None, x[k]) for k in fields)]
    return listed(call, found, "FirewallRuleGroupAssociations")


@instead(R53R, "UpdateFirewallRuleGroupAssociation")
def update_group_association(call):
    x, p = find_group_association(call), call.params
    if p.get("Priority") is not None:
        free_place(call, x["VpcId"], p["Priority"], x)
    x.update(pick(p, "Name", "Priority", "MutationProtection"), ModificationTime=stamp())
    goes(x, "UPDATING", "Updating the Firewall Rule Group Association", "COMPLETE", LINKED)
    return {"FirewallRuleGroupAssociation": shown(x)}


@instead(R53R, "DisassociateFirewallRuleGroup")
def disassociate_group(call):
    x = find_group_association(call)
    if x["MutationProtection"] == "ENABLED":
        text = "The association is protected. Set MutationProtection to DISABLED first."  # words not checked
        raise Refuse("ValidationException", text)
    words = "Deleting the Firewall Rule Group Association"
    return {"FirewallRuleGroupAssociation": shown(remove(x, words))}


# --- settings of a network. From the documentation --------------------------------------------------------------------


def setting(call, kind, field, default, **new):
    """The settings of one network. They exist as soon as somebody looks at them."""
    id_ = call.params["ResourceId"]
    need_vpc(call, id_, "ResourceNotFoundException")
    first = {"rdsc": "rslvr-dc", "rfc": "rslvr-fc", "rc": "rslvr-rc"}[kind]
    x = shelf(call, kind).setdefault(
        id_, {"Id": f"{first}-{short_id(16)}", "OwnerId": ACCOUNT, "ResourceId": id_, field: default, "begun": now()}
    )
    if new:
        x.update(new, begun=now())
    return x


GOES = {"ENABLE": ("ENABLING", "ENABLED"), "DISABLE": ("DISABLING", "DISABLED")}
GOES["USE_LOCAL_RESOURCE_SETTING"] = ("UPDATING_TO_USE_LOCAL_RESOURCE_SETTING", "USE_LOCAL_RESOURCE_SETTING")


def shown_setting(x, field):
    moving = x.get("_moves") and since(x["begun"]) <= BUILD
    return {**shown(x), field: x["_moves"] if moving else x[field]}


@instead(R53R, "GetResolverConfig", "UpdateResolverConfig")
def resolver_config(call):
    new = {}
    if call.operation.startswith("Update"):
        first, last = GOES[call.params["AutodefinedReverseFlag"]]
        new = {"AutodefinedReverse": last, "_moves": first}
    x = setting(call, "rc", "AutodefinedReverse", "ENABLED", **new)
    return {"ResolverConfig": shown_setting(x, "AutodefinedReverse")}


@instead(R53R, "ListResolverConfigs")
def list_resolver_configs(call):
    found = [shown_setting(x, "AutodefinedReverse") for x in shelf(call, "rc").values()]
    return listed(call, found, "ResolverConfigs")


@instead(R53R, "GetResolverDnssecConfig", "UpdateResolverDnssecConfig")
def dnssec_config(call):
    new = {}
    if call.operation.startswith("Update"):
        first, last = GOES[call.params["Validation"]]
        new = {"ValidationStatus": last, "_moves": first}
    x = setting(call, "rdsc", "ValidationStatus", "DISABLED", **new)
    return {"ResolverDNSSECConfig": shown_setting(x, "ValidationStatus")}


@instead(R53R, "ListResolverDnssecConfigs")
def list_dnssec_configs(call):
    """Only the networks where it is on."""
    found = [shown_setting(x, "ValidationStatus") for x in shelf(call, "rdsc").values()]
    found = [x for x in found if x["ValidationStatus"] != "DISABLED"]
    names = {k: k for k in ("Id", "OwnerId", "ResourceId", "ValidationStatus")}
    return listed(call, filtered(call, found, names), "ResolverDnssecConfigs")


@instead(R53R, "GetFirewallConfig", "UpdateFirewallConfig")
def firewall_config(call):
    new = pick(call.params, "FirewallFailOpen")
    return {"FirewallConfig": shown(setting(call, "rfc", "FirewallFailOpen", "DISABLED", **new))}


@instead(R53R, "ListFirewallConfigs")
def list_firewall_configs(call):
    return listed(call, [shown(x) for x in shelf(call, "rfc").values()], "FirewallConfigs")


# --- tags, and policies for other accounts ----------------------------------------------------------------------------

KINDS = ("endpoint", "rule", "log", "list", "group", "group-association")


def with_arn(call, code="ResourceNotFoundException"):
    wanted = call.params.get("ResourceArn") or call.params.get("Arn")
    for kind in KINDS:
        for x in alive(call, kind).values():
            if x["Arn"] == wanted:
                return x
    raise lost(f"The resource '{wanted}' does not exist.", True, code)  # words not checked


@instead(R53R, "ListTagsForResource")
def list_tags(call):
    return listed(call, by_key(with_arn(call)["tags"]), "Tags")


@instead(R53R, "TagResource")
def tag(call):
    x = with_arn(call)
    x["tags"] = tagged(x["tags"], call.params["Tags"])
    return {}


@instead(R53R, "UntagResource")
def untag(call):
    x = with_arn(call)
    x["tags"] = untagged(x["tags"], call.params["TagKeys"])
    return {}


POLICIES = ("FirewallRuleGroupPolicy", "ResolverQueryLogConfigPolicy", "ResolverRulePolicy")


@instead(R53R, *("Put" + p for p in POLICIES))
def put_policy(call):  # from the documentation
    text = call.params[call.operation[3:]]
    try:
        json.loads(text)
    except ValueError:
        raise Refuse("InvalidPolicyDocument", "The policy is not valid JSON.") from None  # words not checked
    with_arn(call, "ResourceNotFoundException" if "Firewall" in call.operation else "UnknownResourceException")[
        "policy"
    ] = text
    return {"ReturnValue": True}


@instead(R53R, *("Get" + p for p in POLICIES))
def get_policy(call):  # from the documentation
    x = with_arn(call, "ResourceNotFoundException" if "Firewall" in call.operation else "UnknownResourceException")
    return {call.operation[3:]: x.get("policy") or ""}


# === Cloud Map ========================================================================================================

LETTERS = string.ascii_lowercase + string.digits


NUMBERS = itertools.count(secrets.randbelow(36**7) + 36**7)


def in_letters(number, n):
    out = ""
    for _ in range(n):
        number, rest = divmod(number, len(LETTERS))
        out += LETTERS[rest]
    return out[::-1]


def made_of(n, call, *words):
    """The ID of a thing comes from its name: who deletes it and makes it again gets the same one."""
    text = "/".join([ACCOUNT, call.region, *words])
    return in_letters(int.from_bytes(hashlib.sha256(text.encode()).digest(), "big"), n)


def step(call, type_, targets, change_id=None):
    """Most changes are orders. The answer is their number, and one asks later how it went."""
    id_ = f"{made_of(32, call, *targets.values())}-{in_letters(next(NUMBERS), 8)}"
    x = {"Id": id_, "OwnerAccount": ACCOUNT, "Type": type_, "Targets": targets}
    x.update(CreateDate=now(), begun=now(), change=change_id)
    shelf(call, "operation")[id_] = x
    return {"OperationId": id_}


def dns_change(call, space, together=False):
    """The number of the change in Route 53. together: changes of instances in the same moment are one change."""
    zone = zone_of(space)
    if zone is None:
        return None
    if together and since(zone.get("batch", (datetime.min.replace(tzinfo=timezone.utc),))[0]) < 0.3:
        return zone["batch"][1]
    id_ = change()["Id"].split("/")[-1]
    if together:
        zone["batch"] = now(), id_
    return id_


def zone_of(space):
    id_ = space["Properties"]["DnsProperties"].get("HostedZoneId")
    return find_zone(id_) if id_ else None


def shown_step(x):
    out = {**pick(x, "Id", "OwnerAccount", "Type", "CreateDate"), "Status": "PENDING", "UpdateDate": x["CreateDate"]}
    out["Targets"] = dict(x["Targets"])
    lasts = BUILD if x["Type"] in ("CREATE_NAMESPACE", "DELETE_NAMESPACE") else QUICK
    if since(x["begun"]) > lasts:
        out.update(Status="SUCCESS", UpdateDate=x["CreateDate"] + timedelta(seconds=lasts))
        if x["change"]:
            out["Targets"]["ROUTE_53_CHANGE_ID"] = x["change"]
    return out


@instead(MAP, "GetOperation")
def get_operation(call):
    x = shelf(call, "operation").get(call.params["OperationId"])
    if x is None:
        raise Refuse("OperationNotFound", f"Operation {call.params['OperationId']} not found.")  # words not checked
    return {"Operation": shown_step(x)}


def map_filter(call, found, fields):
    for f in call.params.get("Filters") or []:
        value, how = fields[f["Name"]], f.get("Condition") or "EQ"
        if how == "BEGINS_WITH":
            found = [x for x in found if str(value(x)).startswith(f["Values"][0])]
        elif how == "BETWEEN":
            low, high = f["Values"]
            found = [x for x in found if float(low) <= float(value(x)) <= float(high)]
        else:
            found = [x for x in found if value(x) in f["Values"]]
    return found


@instead(MAP, "ListOperations")
def list_operations(call):
    fields = {
        "NAMESPACE_ID": lambda x: x["Targets"].get("NAMESPACE"),
        "SERVICE_ID": lambda x: x["Targets"].get("SERVICE"),
        "STATUS": lambda x: x["Status"],
        "TYPE": lambda x: x["Type"],
        "UPDATE_DATE": lambda x: x["UpdateDate"].timestamp(),
    }
    found = map_filter(call, [shown_step(x) for x in shelf(call, "operation").values()], fields)
    items, more = page(call, [pick(x, "Id", "Status") for x in found], "MaxResults")
    return {"Operations": items, **more}


# --- namespaces -------------------------------------------------------------------------------------------------------


def find_space(call, id_):
    x = shelf(call, "space").get(id_.split("/")[-1])
    if x is None:
        raise Refuse("NamespaceNotFound", f"Failed to find namespace with ID {id_}")
    return x


def services_of(call, space):
    return [x for x in shelf(call, "service").values() if x["NamespaceId"] == space["Id"]]


def shown_space(x):
    """AWS has a field ServiceCount in its documentation, but gives none."""
    return {k: v for k, v in x.items() if k != "tags"}


def soa(source):
    return ((source.get("Properties") or {}).get("DnsProperties") or {}).get("SOA")


@instead(MAP, "CreateHttpNamespace", "CreatePrivateDnsNamespace", "CreatePublicDnsNamespace")
def create_space(call):
    p, name = call.params, call.params["Name"]
    kind = {"H": "HTTP", "Pr": "DNS_PRIVATE", "Pu": "DNS_PUBLIC"}[
        "H" if "Http" in call.operation else call.operation[6:8]
    ]
    id_ = "ns-" + made_of(16, call, kind, name, p.get("Vpc") or "")
    if id_ in shelf(call, "space"):
        raise Refuse("NamespaceAlreadyExists", f"Namespace with name {name} already exists.")  # words not checked
    x = {
        "Id": id_,
        "Name": name,
        "Type": kind,
        **pick(p, "Description", "CreatorRequestId"),
        "Properties": {"DnsProperties": {"SOA": {}}, "HttpProperties": {"HttpName": name}},
        "ResourceOwner": ACCOUNT,
        "CreateDate": now(),
        "tags": deepcopy(p.get("Tags") or []),
    }
    x["Arn"] = arn(call, "namespace/" + x["Id"])
    if kind != "HTTP":
        vpc = {"VPCRegion": call.region, "VPCId": p["Vpc"]} if kind == "DNS_PRIVATE" else None
        if vpc and vpc["VPCId"] not in backend("ec2", call.region).vpcs:
            raise Refuse("InvalidInput", f"The VPC {vpc['VPCId']} does not exist.")  # words not checked
        with LOCKS["route53"]:
            for z in SHELVES["route53", "us-east-1", "zone"].values():
                if vpc and z["name"] == full(name) and vpc in z["vpcs"]:
                    text = (
                        f"The VPC that you're trying to create the namespace in has already the hosted zone {z['id']}"
                    )
                    raise Refuse("NamespaceAlreadyExists", text + " with the same name.")  # words not checked
            ttl = (soa(p) or {"TTL": 15 if vpc else 60})["TTL"]
            zone = new_zone(name, uid(), vpc, p.get("Description"), None, x["Arn"])
            set_soa(zone, ttl)
        x["Properties"]["DnsProperties"] = {"HostedZoneId": zone["id"], "SOA": {"TTL": ttl}}
    shelf(call, "space")[x["Id"]] = x
    return step(call, "CREATE_NAMESPACE", {"NAMESPACE": x["Id"]})


def set_soa(zone, ttl):
    for r in zone["records"]:
        if r["Type"] == "SOA":
            r["TTL"] = ttl


@instead(MAP, "GetNamespace")
def get_space(call):
    return {"Namespace": shown_space(find_space(call, call.params["Id"]))}


@instead(MAP, "ListNamespaces")
def list_spaces(call):
    fields = {
        "TYPE": lambda x: x["Type"],
        "NAME": lambda x: x["Name"],
        "HTTP_NAME": lambda x: x["Properties"]["HttpProperties"]["HttpName"],
        "RESOURCE_OWNER": lambda x: "SELF",
    }
    found = map_filter(call, [shown_space(x) for x in shelf(call, "space").values()], fields)
    items, more = page(call, [{k: v for k, v in x.items() if k != "CreatorRequestId"} for x in found], "MaxResults")
    return {"Namespaces": items, **more}


@instead(MAP, "UpdateHttpNamespace", "UpdatePrivateDnsNamespace", "UpdatePublicDnsNamespace")
def update_space(call):
    x, new = find_space(call, call.params["Id"]), call.params["Namespace"]
    if "Description" in new:
        x["Description"] = new["Description"]
    if soa(new):
        x["Properties"]["DnsProperties"]["SOA"] = soa(new)
        set_soa(find_zone(x["Properties"]["DnsProperties"]["HostedZoneId"]), soa(new)["TTL"])
    return step(call, "UPDATE_NAMESPACE", {"NAMESPACE": x["Id"]}, dns_change(call, x))


@instead(MAP, "DeleteNamespace")
def delete_space(call):
    x = find_space(call, call.params["Id"])
    if services_of(call, x):
        raise Refuse("ResourceInUse", "Namespace has associated services. Delete them first.")  # words not checked
    del shelf(call, "space")[x["Id"]]
    change_id = dns_change(call, x)
    if change_id:
        with LOCKS["route53"]:
            remove_zone(zone_of(x))
    return step(call, "DELETE_NAMESPACE", {"NAMESPACE": x["Id"]}, change_id)


# --- services ---------------------------------------------------------------------------------------------------------


def find_service(call, id_=None):
    id_ = id_ or call.params.get("ServiceId") or call.params["Id"]
    x = shelf(call, "service").get(id_.split("/")[-1])
    if x is None:
        raise Refuse("ServiceNotFound", f"Failed to find service with ID {id_}")
    return x


HIDDEN = ("tags", "instances", "attributes", "revision")


def shown_service(x):
    """AWS has a field InstanceCount in its documentation, but gives none."""
    return {k: v for k, v in x.items() if k not in HIDDEN}


@instead(MAP, "CreateService")
def create_service(call):
    p = call.params
    dns = deepcopy(p.get("DnsConfig"))
    space = find_space(call, p.get("NamespaceId") or (dns or {}).get("NamespaceId") or "")
    if any(x["Name"].lower() == p["Name"].lower() for x in services_of(call, space)):
        raise Refuse("ServiceAlreadyExists", "Service already exists.")  # words not checked
    if dns and space["Type"] == "HTTP":
        raise Refuse("InvalidInput", "DnsConfig is not allowed in an HTTP namespace.")  # words not checked
    if p.get("HealthCheckConfig") and space["Type"] != "DNS_PUBLIC":
        raise Refuse("InvalidInput", "HealthCheckConfig is only for a public DNS namespace.")  # words not checked
    x = {
        "Id": "srv-" + made_of(16, call, space["Id"], p["Name"]),
        "Name": p["Name"],
        "NamespaceId": space["Id"],
        **pick(p, "Description", "CreatorRequestId", "HealthCheckConfig"),
        "Type": "HTTP" if space["Type"] == "HTTP" or p.get("Type") == "HTTP" else "DNS_HTTP",
        "ResourceOwner": ACCOUNT,
        "CreatedByAccount": ACCOUNT,
        "CreateDate": now(),
        "tags": deepcopy(p.get("Tags") or []),
        "instances": {},
        "attributes": {},
        "revision": 1,
        "DnsConfig": {},
    }
    if dns:
        x["DnsConfig"] = {"RoutingPolicy": "MULTIVALUE", **dns, "NamespaceId": space["Id"]}
    if x.get("HealthCheckConfig"):
        x["HealthCheckConfig"].setdefault("FailureThreshold", 1)
    if p.get("HealthCheckCustomConfig") is not None:
        x["HealthCheckCustomConfig"] = {"FailureThreshold": 1}
    x["Arn"] = arn(call, "service/" + x["Id"])
    shelf(call, "service")[x["Id"]] = x
    return {"Service": shown_service(x)}


@instead(MAP, "GetService")
def get_service(call):
    return {"Service": shown_service(find_service(call))}


@instead(MAP, "ListServices")
def list_services(call):
    fields = {"NAMESPACE_ID": lambda x: x["NamespaceId"], "RESOURCE_OWNER": lambda x: "SELF"}
    found = [shown_service(x) for x in map_filter(call, list(shelf(call, "service").values()), fields)]
    found = [{k: v for k, v in x.items() if k != "CreatorRequestId"} for x in found]
    for x in found:
        x["DnsConfig"] = {k: v for k, v in x["DnsConfig"].items() if k != "NamespaceId"}
    items, more = page(call, found, "MaxResults")
    return {"Services": items, **more}


@instead(MAP, "UpdateService")
def update_service(call):
    x, new = find_service(call), call.params["Service"]
    moved = x["instances"] and x["DnsConfig"]  # only then there are records
    x.update(pick(new, "Description", "HealthCheckConfig"))
    if new.get("DnsConfig"):
        x["DnsConfig"]["DnsRecords"] = deepcopy(new["DnsConfig"]["DnsRecords"])
    else:  # what is not in the request goes away
        x["DnsConfig"] = {}
    if "HealthCheckConfig" not in new:
        x.pop("HealthCheckConfig", None)
    write_instances(call, x)
    return step(
        call,
        "UPDATE_SERVICE",
        {"SERVICE": x["Id"]},
        dns_change(call, find_space(call, x["NamespaceId"])) if moved else None,
    )


@instead(MAP, "DeleteService")
def delete_service(call):
    x = find_service(call)
    if x["instances"]:
        raise Refuse("ResourceInUse", "Service contains registered instances; delete the instances first.")
    del shelf(call, "service")[x["Id"]]
    return {}


@instead(MAP, "GetServiceAttributes")
def get_attributes(call):  # from the documentation
    x = find_service(call)
    return {"ServiceAttributes": {"ServiceArn": x["Arn"], "ResourceOwner": ACCOUNT, "Attributes": x["attributes"]}}


@instead(MAP, "UpdateServiceAttributes")
def update_attributes(call):  # from the documentation
    x = find_service(call)
    new = {**x["attributes"], **call.params["Attributes"]}
    if len(new) > 30:
        text = (
            "The attribute can't be added to the service because you've exceeded the quota for the number of attributes"
        )
        raise Refuse("ServiceAttributesLimitExceededException", text + " you can add to a service.")
    x["attributes"] = new
    return {}


@instead(MAP, "DeleteServiceAttributes")
def delete_attributes(call):  # from the documentation
    x = find_service(call)
    x["attributes"] = {k: v for k, v in x["attributes"].items() if k not in call.params["Attributes"]}
    return {}


# --- instances --------------------------------------------------------------------------------------------------------


def values(kind, a):
    """What the record of an instance says."""
    if kind == "SRV":
        return f"1 1 {a.get('AWS_INSTANCE_PORT')} "
    return {"A": a.get("AWS_INSTANCE_IPV4"), "AAAA": a.get("AWS_INSTANCE_IPV6"), "CNAME": a.get("AWS_INSTANCE_CNAME")}[
        kind
    ]


def write_instances(call, x):
    """The records of all instances of a service in its zone."""
    space = find_space(call, x["NamespaceId"])
    if zone_of(space) is None:
        return
    with LOCKS["route53"]:
        zone = zone_of(space)
        name, config = full(f"{x['Name']}.{space['Name']}"), x["DnsConfig"] or {"DnsRecords": []}
        records = [r for r in zone["records"] if r["Name"] != name and not r["Name"].endswith("." + name)]
        for id_, i in x["instances"].items():
            a = i["Attributes"]
            way = {"MultiValueAnswer": True} if config.get("RoutingPolicy") == "MULTIVALUE" else {"Weight": 1}
            for r in config["DnsRecords"]:
                one = {"Name": name, "Type": r["Type"], "SetIdentifier": id_, **way}
                if a.get("AWS_ALIAS_DNS_NAME"):
                    target = {"HostedZoneId": "Z35SXDOTRQ7X7K", "DNSName": full(a["AWS_ALIAS_DNS_NAME"])}
                    records.append({**one, "AliasTarget": {**target, "EvaluateTargetHealth": True}})
                    continue
                value = values(r["Type"], a)
                if r["Type"] == "SRV":
                    host = full(f"{id_}.{name}")
                    value += host
                    for kind in ("A", "AAAA"):
                        if values(kind, a):
                            own = {**one, "Name": host, "Type": kind, "TTL": r["TTL"]}
                            records.append({**own, "ResourceRecords": [{"Value": values(kind, a)}]})
                records.append({**one, "TTL": r["TTL"], "ResourceRecords": [{"Value": value}]})
        zone["records"] = records


def for_instance(call, x):
    """A service without DNS has nothing to do in Route 53, and says so."""
    return dns_change(call, find_space(call, x["NamespaceId"]), True) if x["DnsConfig"] else "DNS_UPDATE_SKIPPED"


def find_instance(call, x):
    id_ = call.params["InstanceId"]
    if id_ not in x["instances"]:
        raise Refuse(
            "InstanceNotFound", f"Failed to find instance with ID {id_} in service {x['Id']}"
        )  # words not checked
    return x["instances"][id_]


@instead(MAP, "RegisterInstance")
def register(call):
    x, p = find_service(call), call.params
    a, alias = p["Attributes"], p["Attributes"].get("AWS_ALIAS_DNS_NAME")
    need = {
        "A": "AWS_INSTANCE_IPV4",
        "AAAA": "AWS_INSTANCE_IPV6",
        "CNAME": "AWS_INSTANCE_CNAME",
        "SRV": "AWS_INSTANCE_PORT",
    }
    for r in (x.get("DnsConfig") or {}).get("DnsRecords", []):
        if not a.get(need[r["Type"]]) and not alias:
            text = f"The attribute {need[r['Type']]} is required for a record of type {r['Type']}."  # words not checked
            raise Refuse("InvalidInput", text)
    a = dict(a)
    if a.get("AWS_EC2_INSTANCE_ID"):
        a.setdefault("AWS_INSTANCE_IPV4", address_of(call, a["AWS_EC2_INSTANCE_ID"]))
    x["instances"][p["InstanceId"]] = {**pick(p, "CreatorRequestId"), "Attributes": a, "health": "HEALTHY"}
    x["instances"][p["InstanceId"]]["health"] = a.get("AWS_INIT_HEALTH_STATUS", "HEALTHY")
    x["revision"] += 1
    write_instances(call, x)
    return step(call, "REGISTER_INSTANCE", {"INSTANCE": p["InstanceId"], "SERVICE": x["Id"]}, for_instance(call, x))


def address_of(call, id_):
    try:
        return backend("ec2", call.region).get_instance(id_).private_ip
    except Exception:
        raise Refuse("InvalidInput", f"The EC2 instance {id_} does not exist.") from None  # words not checked


@instead(MAP, "GetInstance")
def get_instance(call):
    i = find_instance(call, find_service(call))
    about = {"Id": call.params["InstanceId"], **pick(i, "Attributes"), "CreatedByAccount": ACCOUNT}
    return {"ResourceOwner": ACCOUNT, "Instance": about}


@instead(MAP, "ListInstances")
def list_instances(call):
    found = [
        {"Id": id_, "Attributes": i["Attributes"], "CreatedByAccount": ACCOUNT}
        for id_, i in find_service(call)["instances"].items()
    ]
    items, more = page(call, found, "MaxResults")
    return {"ResourceOwner": ACCOUNT, "Instances": items, **more}


@instead(MAP, "DeregisterInstance")
def deregister(call):
    x = find_service(call)
    find_instance(call, x)
    del x["instances"][call.params["InstanceId"]]
    x["revision"] += 1
    write_instances(call, x)
    return step(
        call, "DEREGISTER_INSTANCE", {"INSTANCE": call.params["InstanceId"], "SERVICE": x["Id"]}, for_instance(call, x)
    )


# from the documentation: the health of instances, and the question where they are


@instead(MAP, "GetInstancesHealthStatus")
def health(call):
    x = find_service(call)
    wanted = call.params.get("Instances") or list(x["instances"])
    for i in wanted:
        if i not in x["instances"]:
            raise Refuse(
                "InstanceNotFound", f"Failed to find instance with ID {i} in service {x['Id']}"
            )  # words not checked
    checked = "HealthCheckConfig" in x or "HealthCheckCustomConfig" in x
    items, more = page(call, wanted, "MaxResults")
    return {"Status": {i: x["instances"][i]["health"] if checked else "UNKNOWN" for i in items}, **more}


@instead(MAP, "UpdateInstanceCustomHealthStatus")
def own_health(call):
    x = find_service(call)
    i = find_instance(call, x)
    if "HealthCheckCustomConfig" not in x:
        text = "The service has no custom health check."  # words not checked
        raise Refuse("CustomHealthNotFound", text)
    i["health"] = call.params["Status"]
    x["revision"] += 1
    return {}


def called(call):
    p = call.params
    space = next((x for x in shelf(call, "space").values() if x["Name"] == p["NamespaceName"]), None)
    if space is None:
        raise Refuse(
            "NamespaceNotFound", f"Failed to find namespace with name {p['NamespaceName']}"
        )  # words not checked
    for x in services_of(call, space):
        if x["Name"] == p["ServiceName"]:
            return x
    raise Refuse("ServiceNotFound", f"Failed to find service with name {p['ServiceName']}")  # words not checked


@instead(MAP, "DiscoverInstances")
def discover(call):
    p, x = call.params, called(call)
    fits = lambda i, wanted: all(i["Attributes"].get(k) == v for k, v in (wanted or {}).items())
    found = {k: i for k, i in x["instances"].items() if fits(i, p.get("QueryParameters"))}
    found = {k: i for k, i in found.items() if fits(i, p.get("OptionalParameters"))} or found
    how, well = (
        p.get("HealthStatus") or "HEALTHY_OR_ELSE_ALL",
        {k for k, i in found.items() if i["health"] == "HEALTHY"},
    )
    if how != "ALL" and (well or how != "HEALTHY_OR_ELSE_ALL"):
        found = {k: i for k, i in found.items() if (k in well) != (how == "UNHEALTHY")}
    checked = "HealthCheckConfig" in x or "HealthCheckCustomConfig" in x
    instances = [
        {
            "InstanceId": k,
            "NamespaceName": p["NamespaceName"],
            "ServiceName": x["Name"],
            "HealthStatus": i["health"] if checked else "UNKNOWN",
            "Attributes": i["Attributes"],
        }
        for k, i in list(found.items())[: p.get("MaxResults") or 100]
    ]
    return {"Instances": instances, "InstancesRevision": x["revision"]}


@instead(MAP, "DiscoverInstancesRevision")
def revision(call):
    return {"InstancesRevision": called(call)["revision"]}


# --- tags -------------------------------------------------------------------------------------------------------------


def map_thing(call):
    wanted = call.params["ResourceARN"]
    for kind in ("space", "service"):
        for x in shelf(call, kind).values():
            if x["Arn"] == wanted:
                return x
    raise Refuse("ResourceNotFoundException", f"Resource not found: {wanted}")  # words not checked


@instead(MAP, "ListTagsForResource")
def map_tags(call):
    return {"Tags": by_key(map_thing(call)["tags"])}


@instead(MAP, "TagResource")
def map_tag(call):
    x = map_thing(call)
    x["tags"] = tagged(x["tags"], call.params["Tags"])
    return {}


@instead(MAP, "UntagResource")
def map_untag(call):
    x = map_thing(call)
    x["tags"] = untagged(x["tags"], call.params["TagKeys"])
    return {}
