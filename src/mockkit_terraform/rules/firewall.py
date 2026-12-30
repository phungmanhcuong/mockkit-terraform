"""Network Firewall: rule groups, policies, TLS inspection, firewalls with an endpoint in each zone, and their logs.

Compared with recordings of real AWS, except where a line says "from the documentation".
"""

import re

from ..layer import Refuse, after, backend, instead, now
from ..shelves import SHELVES, arn, by_key, deepcopy, ec2_id, page, pick, shelf, since, tagged, tidy, uid, untagged

SERVICE = "network-firewall"
OWN_KEY = {"KeyId": "AWS_OWNED_KMS_KEY", "Type": "AWS_OWNED_KMS_KEY"}
BUILD, REMOVE = 4, 3  # seconds. On AWS a firewall needs about 5 minutes for each
KINDS = {  # kind: the name of its fields in requests and answers
    "group": "RuleGroup",
    "policy": "FirewallPolicy",
    "tls": "TLSInspectionConfiguration",
    "firewall": "Firewall",
}


def own_key(call):
    """Without a key of your own, AWS takes one of its own."""
    key = deepcopy(call.params.get("EncryptionConfiguration") or OWN_KEY)
    return OWN_KEY if key.get("Type") == "AWS_OWNED_KMS_KEY" else key


def find(call, kind, missing_ok=False):
    p, word, things = call.params, KINDS[kind], tidy(shelf(call, kind))
    key, name = p.get(word + "Arn"), p.get(word + "Name")
    for x in things.values():
        if x["arn"] == key or not key and x["name"] == name and p.get("Type", x.get("type")) == x.get("type"):
            return x
    if missing_ok:
        return None
    raise Refuse("ResourceNotFoundException", "No object with the provided name or resource identifier was found")


def current(call, x):
    """Whoever changes something must have seen its last version."""
    token = call.params.get("UpdateToken")
    if token and token != x["token"]:
        raise Refuse("InvalidTokenException", "Update token is invalid.")


def changed(x):
    x["token"], x["changed"] = uid(), now()


def new(call, kind, arn_, **more):
    word = KINDS[kind]
    name = call.params[word + "Name"]
    if any(x["arn"] == arn_ for x in tidy(shelf(call, kind)).values()):
        raise Refuse("InvalidRequestException", f"A resource with the specified name already exists: {name}")
    x = {
        "name": name,
        "arn": arn_,
        "id": uid(),
        "tags": deepcopy(call.params.get("Tags") or []),
        "key": own_key(call),
        "about": call.params.get("Description"),
        **more,
    }
    changed(x)
    return x


def head(x, kind, tags):
    """What all kinds say about themselves."""
    word = KINDS[kind]
    out = {
        word + "Arn": x["arn"],
        word + "Name": x["name"],
        word + "Id": x["id"],
        word + "Status": "DELETING" if x.get("deleted") else "ACTIVE",
        "Tags": tags,
        "EncryptionConfiguration": x["key"],
        "LastModifiedTime": x["changed"],
    }
    return {**out, "Description": x["about"]} if x["about"] else out


# --- rule groups ------------------------------------------------------------------------------------------------------


def used(source):
    """How much of its capacity a group needs."""
    if "RulesSourceList" in source:
        x = source["RulesSourceList"]
        return len(x["Targets"]) * len(x["TargetTypes"]) + 1
    if "StatefulRules" in source:
        return len(source["StatefulRules"])
    if "StatelessRulesAndCustomActions" in source:
        total = 0
        for r in source["StatelessRulesAndCustomActions"]["StatelessRules"]:
            m, n = r["RuleDefinition"]["MatchAttributes"], 1
            for k in ("Protocols", "Sources", "SourcePorts", "Destinations", "DestinationPorts"):
                n *= max(1, len(m.get(k) or []))
            total += n
        return total
    lines = re.sub(r"\\\s*\n", " ", source.get("RulesString") or "").splitlines()
    return sum(bool(x.strip()) and not x.strip().startswith("#") for x in lines)


def rules(call, type_, capacity):
    p = call.params
    content = deepcopy(p.get("RuleGroup")) or {"RulesSource": {"RulesString": p.get("Rules")}}
    if p.get("Rules") and p.get("RuleGroup"):
        raise Refuse("InvalidRequestException", "Exactly one of Rules or RuleGroup must be set")
    source = content["RulesSource"]
    for r in (source.get("StatelessRulesAndCustomActions") or {}).get("StatelessRules", []):
        r["RuleDefinition"]["Actions"].sort()
        flags = r["RuleDefinition"]["MatchAttributes"].get("TCPFlags") or []
        for f in flags:
            f["Flags"] = f.get("Flags", [])
    if (type_ == "STATELESS") != ("StatelessRulesAndCustomActions" in source):
        raise Refuse("InvalidRequestException", "Rule group type and rules source do not match")
    n = used(source)
    if n > capacity:
        raise Refuse("InsufficientCapacityException", f"Rule group capacity exceeded: {n} of {capacity}")
    return content, n


def uses(call, group_arn):
    return sum(
        any(r["ResourceArn"] == group_arn for r in references(x["content"]))
        for x in tidy(shelf(call, "policy")).values()
    )


def group(call, x, tags, count=True):
    out = {
        **head(x, "group", tags),
        "Type": x["type"],
        "Capacity": x["capacity"],
        "ConsumedCapacity": x["used"],
    }
    if x.get("source"):
        out["SourceMetadata"] = x["source"]
    return {**out, "NumberOfAssociations": uses(call, x["arn"])} if count else out


@instead(SERVICE, "CreateRuleGroup")
def create_group(call):
    p = call.params
    content, n = rules(call, p["Type"], p["Capacity"])
    kind = "stateless" if p["Type"] == "STATELESS" else "stateful"
    x = new(call, "group", arn(call, f"{kind}-rulegroup/{p['RuleGroupName']}"), type=p["Type"], capacity=p["Capacity"])
    x.update(content=content, used=n, source=p.get("SourceMetadata"))
    if not p.get("DryRun"):
        shelf(call, "group")[x["id"]] = x
    return {"UpdateToken": x["token"], "RuleGroupResponse": group(call, x, x["tags"], False)}


@instead(SERVICE, "DescribeRuleGroup")
def describe_group(call):
    x = find(call, "group")
    out = {"UpdateToken": x["token"], "RuleGroupResponse": group(call, x, by_key(x["tags"]))}
    return out if x.get("deleted") else {**out, "RuleGroup": x["content"]}


@instead(SERVICE, "DescribeRuleGroupMetadata")
def describe_group_metadata(call):
    x = find(call, "group")
    out = {"RuleGroupArn": x["arn"], "RuleGroupName": x["name"], "Type": x["type"], "Capacity": x["capacity"]}
    out["LastModifiedTime"] = x["changed"]
    return {**out, **pick({"Description": x["about"]}, "Description"), **pick(x["content"], "StatefulRuleOptions")}


@instead(SERVICE, "UpdateRuleGroup")
def update_group(call):
    x = find(call, "group")
    current(call, x)
    content, n = rules(call, x["type"], x["capacity"])
    if not call.params.get("DryRun"):
        x.update(content=content, used=n, about=call.params.get("Description"))
        x["key"] = own_key(call)
        changed(x)
    return {"UpdateToken": x["token"], "RuleGroupResponse": group(call, x, by_key(x["tags"]), False)}


@instead(SERVICE, "DeleteRuleGroup")
def delete_group(call):
    return delete(call, "group", uses, lambda x: {"RuleGroupResponse": group(call, x, [], False)})


def delete(call, kind, count, answer):
    x = find(call, kind)
    if x.get("deleted") or count(call, x["arn"]):
        raise Refuse("InvalidOperationException", f"Unable to delete the object because it is still in use: {x['arn']}")
    x["deleted"], x["changed"] = now(), now()
    return answer(x)


# --- policies ---------------------------------------------------------------------------------------------------------


def references(content):
    return (content.get("StatelessRuleGroupReferences") or []) + (content.get("StatefulRuleGroupReferences") or [])


def checked(call):
    """The groups must exist, be of the right kind, and work in the order of the policy."""
    content = deepcopy(call.params["FirewallPolicy"])
    order = (content.get("StatefulEngineOptions") or {}).get("RuleOrder", "DEFAULT_ACTION_ORDER")
    groups = {x["arn"]: x for x in tidy(shelf(call, "group")).values()}
    sums = {"STATELESS": 0, "STATEFUL": 0}
    for word, kind in (("Stateless", "STATELESS"), ("Stateful", "STATEFUL")):
        for r in content.get(word + "RuleGroupReferences") or []:
            if ":aws-managed:" in r["ResourceArn"]:
                continue
            g = groups.get(r["ResourceArn"])
            if g is None or g["type"] != kind or g.get("deleted"):
                raise Refuse("InvalidRequestException", f"Rule group not found: {r['ResourceArn']}")
            own = (g["content"].get("StatefulRuleOptions") or {}).get("RuleOrder", "DEFAULT_ACTION_ORDER")
            if kind == "STATEFUL" and own != order:
                raise Refuse("InvalidRequestException", f"Rule group has another rule order: {r['ResourceArn']}")
            sums[kind] += g["capacity"]
    return content, sums


def policy_uses(call, policy_arn):
    return sum(x["policy"] == policy_arn for x in shelf(call, "firewall").values())


def policy(call, x, tags, count=True):
    out = {
        **head(x, "policy", tags),
        "ConsumedStatelessRuleCapacity": x["sums"]["STATELESS"],
        "ConsumedStatefulRuleCapacity": x["sums"]["STATEFUL"],
        "ConsumedStatefulDomainCapacity": 0,
    }
    return {**out, "NumberOfAssociations": policy_uses(call, x["arn"])} if count else out


@instead(SERVICE, "CreateFirewallPolicy")
def create_policy(call):
    content, sums = checked(call)
    x = new(
        call, "policy", arn(call, "firewall-policy/" + call.params["FirewallPolicyName"]), content=content, sums=sums
    )
    if not call.params.get("DryRun"):
        shelf(call, "policy")[x["id"]] = x
    return {"UpdateToken": x["token"], "FirewallPolicyResponse": policy(call, x, x["tags"], False)}


@instead(SERVICE, "DescribeFirewallPolicy")
def describe_policy(call):
    x = find(call, "policy")
    out = {"UpdateToken": x["token"], "FirewallPolicyResponse": policy(call, x, by_key(x["tags"]))}
    return out if x.get("deleted") else {**out, "FirewallPolicy": x["content"]}


@instead(SERVICE, "UpdateFirewallPolicy")
def update_policy(call):
    x = find(call, "policy")
    current(call, x)
    content, sums = checked(call)
    if not call.params.get("DryRun"):
        x.update(content=content, sums=sums, about=call.params.get("Description"))
        x["key"] = own_key(call)
        changed(x)
    return {"UpdateToken": x["token"], "FirewallPolicyResponse": policy(call, x, by_key(x["tags"]), False)}


@instead(SERVICE, "DeleteFirewallPolicy")
def delete_policy(call):
    return delete(call, "policy", policy_uses, lambda x: {"FirewallPolicyResponse": policy(call, x, [], False)})


# --- TLS inspection ---------------------------------------------------------------------------------------------------


def tls_uses(call, tls_arn):
    return sum(x["content"].get("TLSInspectionConfigurationArn") == tls_arn for x in shelf(call, "policy").values())


def certificates(call, content):
    found = {}
    for c in content.get("ServerCertificateConfigurations") or []:
        for a in [c.get("CertificateAuthorityArn"), *(s.get("ResourceArn") for s in c.get("ServerCertificates") or [])]:
            if a:
                cert = backend("acm", call.region)._certificates.get(a)
                if cert is None:
                    raise Refuse("InvalidRequestException", f"Certificate not found: {a}")
                found[a] = cert
    return found


def tls(call, x, tags, count=True):
    out = head(x, "tls", tags)
    return {**out, "NumberOfAssociations": tls_uses(call, x["arn"])} if count else out


@instead(SERVICE, "CreateTLSInspectionConfiguration")
def create_tls(call):
    content = deepcopy(call.params["TLSInspectionConfiguration"])
    certificates(call, content)
    x = new(
        call, "tls", arn(call, "tls-configuration/" + call.params["TLSInspectionConfigurationName"]), content=content
    )
    shelf(call, "tls")[x["id"]] = x
    return {"UpdateToken": x["token"], "TLSInspectionConfigurationResponse": tls(call, x, x["tags"], False)}


@instead(SERVICE, "DescribeTLSInspectionConfiguration")
def describe_tls(call):
    x = find(call, "tls")
    about = tls(call, x, by_key(x["tags"]))
    out = {"UpdateToken": x["token"], "TLSInspectionConfigurationResponse": about}
    if x.get("deleted"):
        return out
    if since(x["changed"]) > 1:  # AWS looks at the certificate a while later
        shown = {
            a: {"CertificateArn": a, "CertificateSerial": serial(cert), "Status": "ISSUED"}
            for a, cert in certificates(call, x["content"]).items()
        }
        for c in x["content"].get("ServerCertificateConfigurations") or []:
            if c.get("CertificateAuthorityArn"):
                about["CertificateAuthority"] = shown[c["CertificateAuthorityArn"]]
            if c.get("ServerCertificates"):
                about["Certificates"] = [shown[s["ResourceArn"]] for s in c["ServerCertificates"]]
    return {**out, "TLSInspectionConfiguration": x["content"]}


def serial(cert):
    n = f"{cert._cert.serial_number:x}"
    n = n.zfill(len(n) + len(n) % 2)
    return ":".join(n[i : i + 2] for i in range(0, len(n), 2))


@instead(SERVICE, "UpdateTLSInspectionConfiguration")
def update_tls(call):
    x = find(call, "tls")
    current(call, x)
    content = deepcopy(call.params["TLSInspectionConfiguration"])
    certificates(call, content)
    x.update(content=content, about=call.params.get("Description"))
    changed(x)
    return {"UpdateToken": x["token"], "TLSInspectionConfigurationResponse": tls(call, x, by_key(x["tags"]), False)}


@instead(SERVICE, "DeleteTLSInspectionConfiguration")
def delete_tls(call):
    return delete(call, "tls", tls_uses, lambda x: {"TLSInspectionConfigurationResponse": tls(call, x, [], False)})


# --- firewalls --------------------------------------------------------------------------------------------------------

PROTECTIONS = {
    "DeleteProtection": "UpdateFirewallDeleteProtection",
    "SubnetChangeProtection": "UpdateSubnetChangeProtection",
    "FirewallPolicyChangeProtection": "UpdateFirewallPolicyChangeProtection",
    "AvailabilityZoneChangeProtection": "UpdateAvailabilityZoneChangeProtection",
}


def zone_of(call, subnet_id):
    subnet = backend("ec2", call.region).get_subnet(subnet_id)
    return subnet.availability_zone


def subnets(call, wanted, vpc, there=()):
    """One subnet in each zone, all in the network of the firewall."""
    zones = {zone_of(call, m["SubnetId"]) for m in there}
    out = []
    for m in wanted:
        try:
            subnet = backend("ec2", call.region).get_subnet(m["SubnetId"])
        except Exception:
            raise Refuse("InvalidRequestException", f"The subnet ID '{m['SubnetId']}' does not exist") from None
        if subnet.vpc_id != vpc:
            raise Refuse("InvalidRequestException", f"subnet {m['SubnetId']} is not in vpc {vpc}")
        if subnet.availability_zone in zones:
            raise Refuse("InvalidRequestException", "Only one subnet for each Availability Zone is allowed")
        zones.add(subnet.availability_zone)
        out.append({"SubnetId": m["SubnetId"], "IPAddressType": m.get("IPAddressType") or "IPV4"})
    return out


def firewall(call, x, tags):
    out = {
        "FirewallName": x["name"],
        "FirewallArn": x["arn"],
        "FirewallId": x["id"],
        "FirewallPolicyArn": x["policy"],
        "VpcId": x["vpc"],
        "SubnetMappings": x["subnets"],
        **{k: x["protected"].get(k, False) for k in PROTECTIONS},
        "Tags": tags,
        "EncryptionConfiguration": x["key"],
        "NumberOfAssociations": sum(a["firewall"] == x["arn"] for a in shelf(call, "association").values()),
        "EnabledAnalysisTypes": x["analysis"],
        "NoSourcePreservation": False,
    }
    return {**out, "Description": x["about"]} if x["about"] else out


def status(call, x):
    """An endpoint in each zone, and what has arrived there."""
    if x.get("deleted"):
        return {"Status": "DELETING", "ConfigurationSyncStateSummary": "PENDING"}
    ready = since(x["born"]) > BUILD
    p = next(p for p in shelf(call, "policy").values() if p["arn"] == x["policy"])
    groups = {g["arn"]: g for g in shelf(call, "group").values()}
    there = {p["arn"]: {"SyncStatus": "IN_SYNC", "UpdateToken": p["token"]}}
    for r in references(p["content"]):
        token = groups[r["ResourceArn"]]["token"] if r["ResourceArn"] in groups else p["token"]
        there[r["ResourceArn"]] = {"SyncStatus": "IN_SYNC", "UpdateToken": token}
    states = {}
    for m in x["subnets"]:
        point = {"SubnetId": m["SubnetId"], "Status": "READY" if ready else "CREATING"}
        if ready:
            point["EndpointId"] = x["endpoints"].setdefault(m["SubnetId"], ec2_id("vpce"))
            endpoint(call, x, m["SubnetId"])
        states[zone_of(call, m["SubnetId"])] = {"Attachment": point, "Config": there if ready else {}}
    return {
        "Status": "READY" if ready else "PROVISIONING",
        "ConfigurationSyncStateSummary": "IN_SYNC" if ready else "PENDING",
        "SyncStates": states,
    }


def endpoint(call, x, subnet_id):
    """Routes can lead to it, so EC2 must know it."""
    ec2, id_ = backend("ec2", call.region), x["endpoints"][subnet_id]
    if id_ not in ec2.vpc_end_points:
        made = ec2.create_vpc_endpoint(
            vpc_id=x["vpc"],
            service_name=f"com.amazonaws.vpce.{call.region}.vpce-svc-{id_[5:]}",
            endpoint_type="GatewayLoadBalancer",
            policy_document="",
            route_table_ids=[],
            subnet_ids=[subnet_id],
        )
        del ec2.vpc_end_points[made.id]
        made.id, made.state = id_, "available"
        ec2.vpc_end_points[id_] = made


@after("ec2", "DescribeSubnets")
def fewer_addresses(call):
    """Each endpoint takes one."""
    used = [
        s for x in SHELVES[SERVICE, call.region, "firewall"].values() for s in x["endpoints"] if not x.get("deleted")
    ]
    for s in call.answer["Subnets"]:
        s["AvailableIpAddressCount"] -= used.count(s["SubnetId"])


@instead(SERVICE, "CreateFirewall")
def create_firewall(call):
    p = call.params
    if not any(x["arn"] == p["FirewallPolicyArn"] and not x.get("deleted") for x in shelf(call, "policy").values()):
        raise Refuse("InvalidRequestException", f"Firewall policy not found: {p['FirewallPolicyArn']}")
    where = subnets(call, p.get("SubnetMappings") or [], p.get("VpcId"))
    x = new(
        call, "firewall", arn(call, "firewall/" + p["FirewallName"]), policy=p["FirewallPolicyArn"], vpc=p.get("VpcId")
    )
    x.update(subnets=where, born=now(), endpoints={}, logs=[], analysis=deepcopy(p.get("EnabledAnalysisTypes") or []))
    x["protected"] = {k: bool(p.get(k)) for k in PROTECTIONS}
    shelf(call, "firewall")[x["id"]] = x
    return {
        "Firewall": firewall(call, x, x["tags"]),
        "FirewallStatus": {"Status": "PROVISIONING", "ConfigurationSyncStateSummary": "PENDING"},
    }


@instead(SERVICE, "DescribeFirewall")
def describe_firewall(call):
    x = find(call, "firewall")
    return {
        "UpdateToken": x["token"],
        "Firewall": firewall(call, x, by_key(x["tags"])),
        "FirewallStatus": status(call, x),
    }


@instead(SERVICE, "DescribeFirewallMetadata")
def describe_firewall_metadata(call):
    x, found = find(call, "firewall"), None
    found = status(call, x)
    out = {"FirewallArn": x["arn"], "FirewallPolicyArn": x["policy"], "Status": found["Status"]}
    zones = {z: {"IPAddressType": "IPV4"} for z in found.get("SyncStates", {})}
    return {**out, "SupportedAvailabilityZones": zones}


@instead(SERVICE, "DeleteFirewall")
def delete_firewall(call):
    x = find(call, "firewall")
    if x["protected"]["DeleteProtection"]:
        raise Refuse("InvalidOperationException", f"Unable to delete the firewall because it is protected: {x['arn']}")
    if x["logs"]:
        raise Refuse("InvalidOperationException", "Remove the logging configuration of the firewall first")
    if any(a["firewall"] == x["arn"] for a in shelf(call, "association").values()):
        raise Refuse("InvalidOperationException", "Remove the endpoint associations of the firewall first")
    last = {**status(call, x), "Status": "DELETING", "ConfigurationSyncStateSummary": "PENDING"}
    x["deleted"] = now()
    for id_ in x["endpoints"].values():
        backend("ec2", call.region).vpc_end_points.pop(id_, None)
    about = firewall(call, x, [])
    about.pop("NoSourcePreservation")
    return {"Firewall": about, "FirewallStatus": last}


def one_more(call, x, **more):
    changed(x)
    return {"FirewallArn": x["arn"], "FirewallName": x["name"], "UpdateToken": x["token"], **more}


def protect(field, operation):
    @instead(SERVICE, operation)
    def change(call):
        x = find(call, "firewall")
        current(call, x)
        x["protected"][field] = bool(call.params[field])
        return one_more(call, x, **{field: x["protected"][field]})


for _field, _operation in PROTECTIONS.items():
    protect(_field, _operation)


def open_for(x, field, what):
    if x["protected"][field]:
        raise Refuse("InvalidOperationException", f"Unable to change {what} of the firewall because it is protected")


@instead(SERVICE, "AssociateFirewallPolicy")
def associate_policy(call):
    x = find(call, "firewall")
    current(call, x)
    open_for(x, "FirewallPolicyChangeProtection", "the policy")
    if not any(p["arn"] == call.params["FirewallPolicyArn"] for p in shelf(call, "policy").values()):
        raise Refuse("InvalidRequestException", f"Firewall policy not found: {call.params['FirewallPolicyArn']}")
    x["policy"] = call.params["FirewallPolicyArn"]
    return one_more(call, x, FirewallPolicyArn=x["policy"])


@instead(SERVICE, "AssociateSubnets")
def associate_subnets(call):
    x = find(call, "firewall")
    current(call, x)
    open_for(x, "SubnetChangeProtection", "the subnets")
    x["subnets"] += subnets(call, call.params["SubnetMappings"], x["vpc"], x["subnets"])
    x["born"] = now()
    return one_more(call, x, SubnetMappings=x["subnets"])


@instead(SERVICE, "DisassociateSubnets")
def disassociate_subnets(call):
    x = find(call, "firewall")
    current(call, x)
    open_for(x, "SubnetChangeProtection", "the subnets")
    away = set(call.params["SubnetIds"])
    x["subnets"] = [m for m in x["subnets"] if m["SubnetId"] not in away]
    for s in away & set(x["endpoints"]):
        backend("ec2", call.region).vpc_end_points.pop(x["endpoints"].pop(s), None)
    return one_more(call, x, SubnetMappings=x["subnets"])


@instead(SERVICE, "UpdateFirewallDescription")
def update_description(call):
    x = find(call, "firewall")
    current(call, x)
    x["about"] = call.params.get("Description")
    return one_more(call, x, **pick(call.params, "Description"))


@instead(SERVICE, "UpdateFirewallEncryptionConfiguration")
def update_encryption(call):
    x = find(call, "firewall")
    current(call, x)
    x["key"] = own_key(call)
    return one_more(call, x, EncryptionConfiguration=x["key"])


@instead(SERVICE, "UpdateFirewallAnalysisSettings")
def update_analysis(call):
    x = find(call, "firewall")
    current(call, x)
    x["analysis"] = deepcopy(call.params.get("EnabledAnalysisTypes") or [])
    return one_more(call, x, EnabledAnalysisTypes=x["analysis"])


# --- logs -------------------------------------------------------------------------------------------------------------


@instead(SERVICE, "DescribeLoggingConfiguration")
def describe_logs(call):
    x = find(call, "firewall")
    out = {"FirewallArn": x["arn"], "LoggingConfiguration": {"LogDestinationConfigs": x["logs"]}}
    return {**out, "EnableMonitoringDashboard": x.get("dashboard", False)}


@instead(SERVICE, "UpdateLoggingConfiguration")
def update_logs(call):
    """One change for each request: one more place, one less, or another address."""
    x = find(call, "firewall")
    wanted = deepcopy((call.params.get("LoggingConfiguration") or {}).get("LogDestinationConfigs") or [])
    if abs(len(wanted) - len(x["logs"])) > 1:
        raise Refuse("InvalidRequestException", "Only one logging destination can be changed with each request")
    for w in wanted:
        place = w["LogDestination"]
        if w["LogDestinationType"] == "CloudWatchLogs" and place["logGroup"] not in backend("logs", call.region).groups:
            raise Refuse("InvalidRequestException", f"Log group does not exist: {place['logGroup']}")
        if w["LogDestinationType"] == "S3" and place["bucketName"] not in backend("s3").buckets:
            raise Refuse("InvalidRequestException", f"Bucket does not exist: {place['bucketName']}")
    x["logs"] = wanted
    if "EnableMonitoringDashboard" in call.params:
        x["dashboard"] = bool(call.params["EnableMonitoringDashboard"])
    out = {
        "FirewallArn": x["arn"],
        "FirewallName": x["name"],
        "LoggingConfiguration": {"LogDestinationConfigs": wanted},
    }
    return {**out, "EnableMonitoringDashboard": x.get("dashboard", False)}


# --- endpoints in other networks, sharing: from the documentation -------------------------------------------------------


def association(call, x):
    zone = zone_of(call, x["subnet"]["SubnetId"])
    ready = since(x["born"]) > BUILD
    if ready:
        endpoint(call, {"vpc": x["vpc"], "endpoints": x["endpoints"]}, x["subnet"]["SubnetId"])
    point = {"SubnetId": x["subnet"]["SubnetId"], "Status": "READY" if ready else "CREATING"}
    if ready:
        point["EndpointId"] = x["endpoints"][x["subnet"]["SubnetId"]]
    state = "DELETING" if x.get("deleted") else "READY" if ready else "PROVISIONING"
    about = {
        "VpcEndpointAssociationId": x["id"],
        "VpcEndpointAssociationArn": x["arn"],
        "FirewallArn": x["firewall"],
        "VpcId": x["vpc"],
        "SubnetMapping": x["subnet"],
        "Tags": by_key(x["tags"]),
        **pick(x, "Description"),
    }
    return {
        "VpcEndpointAssociation": about,
        "VpcEndpointAssociationStatus": {"Status": state, "AssociationSyncState": {zone: {"Attachment": point}}},
    }


def find_association(call):
    for x in tidy(shelf(call, "association")).values():
        if x["arn"] == call.params["VpcEndpointAssociationArn"]:
            return x
    raise Refuse("ResourceNotFoundException", "No object with the provided name or resource identifier was found")


@instead(SERVICE, "CreateVpcEndpointAssociation")
def create_association(call):
    p, id_ = call.params, uid()
    find(call, "firewall")
    where = subnets(call, [p["SubnetMapping"]], p["VpcId"])[0]
    x = {
        "id": id_,
        "arn": arn(call, "vpc-endpoint-association/" + id_),
        "firewall": p["FirewallArn"],
        "vpc": p["VpcId"],
    }
    x.update(
        subnet=where, tags=deepcopy(p.get("Tags") or []), born=now(), endpoints={where["SubnetId"]: ec2_id("vpce")}
    )
    x.update(pick(p, "Description"))
    shelf(call, "association")[id_] = x
    return association(call, x)


@instead(SERVICE, "DescribeVpcEndpointAssociation")
def describe_association(call):
    return association(call, find_association(call))


@instead(SERVICE, "DeleteVpcEndpointAssociation")
def delete_association(call):
    x = find_association(call)
    x["deleted"] = now()
    out = association(call, x)
    for id_ in x["endpoints"].values():
        backend("ec2", call.region).vpc_end_points.pop(id_, None)
    return out


@instead(SERVICE, "ListVpcEndpointAssociations")
def list_associations(call):
    wanted = call.params.get("FirewallArn")
    found = [x for x in tidy(shelf(call, "association")).values() if not wanted or x["firewall"] == wanted]
    part, more = page(call, found, "MaxResults")
    return {"VpcEndpointAssociations": [{"VpcEndpointAssociationArn": x["arn"]} for x in part], **more}


@instead(SERVICE, "PutResourcePolicy")
def put_shared(call):
    any_thing(call, call.params["ResourceArn"])
    shelf(call, "shared")[call.params["ResourceArn"]] = call.params["Policy"]
    return {}


@instead(SERVICE, "DescribeResourcePolicy")
def describe_shared(call):
    text = shelf(call, "shared").get(call.params["ResourceArn"])
    if text is None:
        raise Refuse("ResourceNotFoundException", "No object with the provided name or resource identifier was found")
    return {"Policy": text}


@instead(SERVICE, "DeleteResourcePolicy")
def delete_shared(call):
    if shelf(call, "shared").pop(call.params["ResourceArn"], None) is None:
        raise Refuse("ResourceNotFoundException", "No object with the provided name or resource identifier was found")
    return {}


# --- lists and tags ---------------------------------------------------------------------------------------------------


def lists(operation, kind, field, short=""):
    @instead(SERVICE, operation)
    def answer(call):
        p, found = call.params, list(tidy(shelf(call, kind)).values())
        if kind == "group":
            if p.get("Scope") == "MANAGED":
                found = []
            found = [x for x in found if p.get("Type") in (None, x["type"])]
        if kind == "firewall" and p.get("VpcIds"):
            found = [x for x in found if x["vpc"] in p["VpcIds"]]
        part, more = page(call, found, "MaxResults")
        a, n = (short + "Arn", short + "Name")
        return {field: [{a: x["arn"], n: x["name"]} for x in part], **more}


lists("ListRuleGroups", "group", "RuleGroups")
lists("ListFirewallPolicies", "policy", "FirewallPolicies")
lists("ListTLSInspectionConfigurations", "tls", "TLSInspectionConfigurations")
lists("ListFirewalls", "firewall", "Firewalls", "Firewall")


def any_thing(call, arn_):
    for kind in (*KINDS, "association"):
        for x in tidy(shelf(call, kind)).values():
            if x["arn"] == arn_:
                return x
    raise Refuse("ResourceNotFoundException", "No object with the provided name or resource identifier was found")


@instead(SERVICE, "ListTagsForResource")
def list_tags(call):
    part, more = page(call, by_key(any_thing(call, call.params["ResourceArn"])["tags"]), "MaxResults")
    return {"Tags": part, **more}


@instead(SERVICE, "TagResource")
def tag(call):
    x = any_thing(call, call.params["ResourceArn"])
    x["tags"] = tagged(x["tags"], call.params["Tags"])
    return {}


@instead(SERVICE, "UntagResource")
def untag(call):
    x = any_thing(call, call.params["ResourceArn"])
    x["tags"] = untagged(x["tags"], call.params["TagKeys"])
    return {}
