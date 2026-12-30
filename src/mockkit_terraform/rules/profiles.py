"""Route 53 Profiles: DNS settings that many networks share. Application Recovery Controller: clusters with routing controls
and safety rules, and checks that a second place is ready.

moto has none of them.
"""

# from the documentation: everything in this file. No recording of real AWS shows these services

import json
import secrets
from urllib.parse import parse_qsl

from moto.core.parse import PROTOCOL_PARSERS
from moto.core.responses import get_service_model
from werkzeug.datastructures import MultiDict

from ..layer import ACCOUNT, Refuse, backend, instead, now
from ..shelves import SHELVES, arn, deepcopy, page, shelf, short_id, since, tidy, uid

PROFILES, CONTROL, READINESS = "route53profiles", "route53-recovery-control-config", "route53-recovery-readiness"
TAKES = 0.05  # seconds until something is ready. On AWS up to a few minutes. The provider asks only every 5 seconds


def asked(call):
    """The request with the names of the API, wherever a value stands: in the path, behind the ?, or in the body."""
    op = get_service_model(call.service).operation_model(call.operation)
    uri = {}
    for name, shape in (op.input_shape.members if op.input_shape else {}).items():
        if shape.serialization.get("location") == "uri":
            word = shape.serialization.get("name", name)
            uri[word] = call.uri[word.replace("-", "_")]
    query = MultiDict(parse_qsl(call.path.partition("?")[2], keep_blank_values=True))
    request = {
        "body": call.body,
        "headers": {},
        "method": call.method,
        "url_params": uri,
        "url_path": "",
        "values": query,
    }
    return {k: v for k, v in PROTOCOL_PARSERS["rest-json"](op).parse(request).items() if v is not None}


def listed(call, items, name, size="MaxResults", start="NextToken"):
    """One page of a list."""
    call._params = {size: None, start: None, **asked(call)}
    part, more = page(call, items, size, start, start)
    return {name: part, **more}


def shown(x):
    return deepcopy({k: v for k, v in x.items() if k[0] != "_" and v is not None})


# --- Route 53 Profiles ------------------------------------------------------------------------------------------------

DNS_KINDS = {  # start of the last part of an ARN: (type, its name in messages). Only the first type is in the documentation
    "firewall-rule-group": ("FIREWALL_RULE_GROUP", "DNS Firewall rule group"),
    "hostedzone": ("PRIVATE_HOSTED_ZONE", "private hosted zone"),
    "resolver-rule": ("RESOLVER_RULE", "Resolver rule"),
    "vpc-endpoint": ("VPC_ENDPOINT", "VPC endpoint"),
    "resolver-query-log-config": ("RESOLVER_QUERY_LOG_CONFIG", "Resolver query logging configuration"),
}


def alive(call, kind):
    return tidy(shelf(call, kind), "_deleted", TAKES)


def find(call, kind, id_, said):
    x = alive(call, kind).get(id_.rsplit("/", 1)[-1])
    if x is None:
        text = f"{said} with id {id_} does not exist."  # words not checked
        raise Refuse("ResourceNotFoundException", text)
    return x


def profile(call, id_):
    return find(call, "profile", id_, "Profile")


def now_(x, status, words, then):
    """Something starts to change, and is ready a moment later with other words."""
    x.update(ModificationTime=now(), _doing=(status, words), _done=then)
    return moment(x)


def moment(x):
    """A thing as it is at this moment."""
    busy = x.get("_deleted") or since(x["ModificationTime"]) < TAKES
    status, words = x["_doing"] if busy else ("COMPLETE", x["_done"])
    return {**shown(x), "Status": status, "StatusMessage": words}


def record(call, start, **fields):
    id_ = f"{start}-{short_id(17)}"
    return {"Id": id_, "OwnerId": ACCOUNT, "CreationTime": now(), "ModificationTime": now(), "_tags": {}, **fields}


def pairs(tags):
    return {t["Key"]: t["Value"] for t in tags or []}


@instead(PROFILES, "CreateProfile")
def create_profile(call):
    p = asked(call)
    for x in alive(call, "profile").values():
        if x["ClientToken"] == p["ClientToken"]:
            return {"Profile": x["_view"]}
    x = record(call, "rp", Name=p["Name"], ClientToken=p["ClientToken"], ShareStatus="NOT_SHARED")
    x.update(Arn=arn(call, "profile/" + x["Id"]), Status="COMPLETE", StatusMessage="Created Profile")
    x.update(_tags=pairs(p.get("Tags")))
    x["_view"] = shown(x)
    shelf(call, "profile")[x["Id"]] = x
    return {"Profile": x["_view"]}


@instead(PROFILES, "GetProfile")
def get_profile(call):
    return {"Profile": shown(profile(call, call.uri["ProfileId"]))}


@instead(PROFILES, "ListProfiles")
def list_profiles(call):
    fields = ("Id", "Arn", "Name", "ShareStatus")
    return listed(call, [{k: x[k] for k in fields} for x in alive(call, "profile").values()], "ProfileSummaries")


@instead(PROFILES, "DeleteProfile")
def delete_profile(call):
    x = profile(call, call.uri["ProfileId"])
    if any(a["ProfileId"] == x["Id"] and not a.get("_deleted") for a in alive(call, "vpc").values()):
        text = f"Profile {x['Id']} is still associated with a VPC. Disassociate it from all VPCs first."
        raise Refuse("ConflictException", text)  # words not checked
    del shelf(call, "profile")[x["Id"]]
    for id_ in [i for i, a in shelf(call, "resource").items() if a["ProfileId"] == x["Id"]]:
        del shelf(call, "resource")[id_]
    return {"Profile": {**shown(x), "Status": "DELETED", "StatusMessage": "Deleted Profile"}}


# a network can have two profiles, and then their order must be clear


def order(call, vpc, wanted, own=None):
    taken = [a["Priority"] for a in alive(call, "vpc").values() if a["ResourceId"] == vpc and a["Id"] != own]
    if wanted is None and taken:
        text = f"The VPC {vpc} already has a Profile association: a Priority is needed."
    elif wanted is not None and not 100 <= wanted <= 9900:
        text = "The priority must be between 100 and 9900."
    elif wanted in taken:
        text = f"Another Profile association of the VPC {vpc} already uses the priority {wanted}."
    else:
        return wanted or 100
    raise Refuse("ValidationException", text)  # words not checked


@instead(PROFILES, "AssociateProfile")
def associate_profile(call):
    p = asked(call)
    x, vpc = profile(call, p["ProfileId"]), p["ResourceId"].rsplit("/", 1)[-1]
    if vpc not in backend("ec2", call.region).vpcs:
        raise Refuse("ResourceNotFoundException", f"The VPC {vpc} does not exist.")  # words not checked
    there = [a for a in alive(call, "vpc").values() if a["ResourceId"] == vpc and not a.get("_deleted")]
    for a in there:
        if a["ProfileId"] == x["Id"]:
            same = a["Name"] == p["Name"] and p.get("Priority") in (None, a["Priority"])
            text = f"Profile {x['Id']} is already associated with the VPC {vpc}."  # words not checked
            raise Refuse("ResourceExistsException" if same else "ValidationException", text)
    if len(there) == 2:
        text = f"The VPC {vpc} already has the maximum number of Profile associations."  # words not checked
        raise Refuse("LimitExceededException", text)
    a = record(call, "rpassoc", Name=p["Name"], ProfileId=x["Id"], ResourceId=vpc)
    a.update(Priority=order(call, vpc, p.get("Priority")), _tags=pairs(p.get("Tags")))
    a["_arn"] = arn(call, "profile-association/" + a["Id"])
    shelf(call, "vpc")[a["Id"]] = a
    return {"ProfileAssociation": now_(a, "CREATING", "Creating Profile Association", "Created Profile Association")}


@instead(PROFILES, "GetProfileAssociation")
def get_association(call):
    x = find(call, "vpc", call.uri["ProfileAssociationId"], "Profile association")
    return {"ProfileAssociation": moment(x)}


@instead(PROFILES, "UpdateProfileAssociation")
def update_association(call):
    p = asked(call)
    x = find(call, "vpc", p["ProfileAssociationId"], "Profile association")
    if x.get("_deleted"):
        raise Refuse("ConflictException", f"Profile association {x['Id']} is being deleted.")  # words not checked
    if "Priority" in p:
        x["Priority"] = order(call, x["ResourceId"], p["Priority"], x["Id"])
    x["Name"] = p.get("Name", x["Name"])
    return {"ProfileAssociation": now_(x, "UPDATING", "Updating Profile Association", "Updated Profile Association")}


@instead(PROFILES, "ListProfileAssociations")
def list_associations(call):
    p = asked(call)
    all_ = [
        moment(x)
        for x in alive(call, "vpc").values()
        if all(p.get(k) in (None, x[k]) for k in ("ProfileId", "ResourceId"))
    ]
    return listed(call, all_, "ProfileAssociations")


@instead(PROFILES, "DisassociateProfile")
def disassociate_profile(call):
    p = asked(call)
    profile(call, p["ProfileId"])
    for x in alive(call, "vpc").values():
        if (x["ProfileId"], x["ResourceId"]) == (p["ProfileId"], p["ResourceId"]) and not x.get("_deleted"):
            x["_deleted"] = now()
            return {"ProfileAssociation": now_(x, "DELETING", "Deleting Profile Association", None)}
    text = f"Profile {p['ProfileId']} is not associated with {p['ResourceId']}."  # words not checked
    raise Refuse("ResourceNotFoundException", text)


def dns_thing(call, resource):
    """(its type, its name in messages) of something that a profile can hold. It must exist."""
    word, _, id_ = resource.split(":", 5)[-1].partition("/")
    kind = DNS_KINDS.get(word)
    if not kind or not id_:
        text = f"The resource {resource} cannot be associated with a Profile."  # words not checked
        raise Refuse("InvalidParameterException", text)
    if word == "hostedzone":
        zone = SHELVES["route53", "us-east-1", "zone"].get(id_)
        there = zone is not None
        if there and not zone["private"]:
            text = f"The hosted zone {id_} is not a private hosted zone."  # words not checked
            raise Refuse("InvalidParameterException", text)
    elif word == "vpc-endpoint":
        there = id_ in backend("ec2", call.region).vpc_end_points
    else:
        kinds = {"firewall-rule-group": "group", "resolver-rule": "rule", "resolver-query-log-config": "log"}
        there = id_ in SHELVES["route53resolver", call.region, kinds[word]]
    if not there:
        raise Refuse("ResourceNotFoundException", f"The {kind[1]} {id_} does not exist.")  # words not checked
    return kind


def properties(kind, text):
    """The rule groups of the DNS firewall need an order."""
    if kind == "FIREWALL_RULE_GROUP":
        try:
            fine = 100 <= json.loads(text or "")["priority"] <= 9900
        except (ValueError, KeyError, TypeError):
            fine = False
        if not fine:
            words = "ResourceProperties must have a priority between 100 and 9900."  # words not checked
            raise Refuse("InvalidParameterException", words)
    return text


@instead(PROFILES, "AssociateResourceToProfile")
def associate_resource(call):
    p = asked(call)
    x = profile(call, p["ProfileId"])
    kind, said = dns_thing(call, p["ResourceArn"])
    if any(
        (a["ProfileId"], a["ResourceArn"]) == (x["Id"], p["ResourceArn"]) and not a.get("_deleted")
        for a in alive(call, "resource").values()
    ):
        text = f"{p['ResourceArn']} is already associated with Profile {x['Id']}."  # words not checked
        raise Refuse("ConflictException", text)
    a = record(call, "rpr", Name=p["Name"], ProfileId=x["Id"], ResourceArn=p["ResourceArn"], ResourceType=kind)
    a.update(ResourceProperties=properties(kind, p.get("ResourceProperties")), _said=said)
    shelf(call, "resource")[a["Id"]] = a
    return changing(a)


def changing(a):
    first = f"Updating the Profile to {a['_said']} association"
    then = f"Completed creation of Profile to {a['_said']} association"
    return {"ProfileResourceAssociation": now_(a, "UPDATING", first, then)}


@instead(PROFILES, "GetProfileResourceAssociation")
def get_resource(call):
    x = find(call, "resource", call.uri["ProfileResourceAssociationId"], "Profile resource association")
    return {"ProfileResourceAssociation": moment(x)}


@instead(PROFILES, "UpdateProfileResourceAssociation")
def update_resource(call):
    p = asked(call)
    x = find(call, "resource", p["ProfileResourceAssociationId"], "Profile resource association")
    if "ResourceProperties" in p:
        x["ResourceProperties"] = properties(x["ResourceType"], p["ResourceProperties"])
    x["Name"] = p.get("Name", x["Name"])
    return changing(x)


@instead(PROFILES, "ListProfileResourceAssociations")
def list_resources(call):
    p = asked(call)
    profile(call, p["ProfileId"])
    all_ = [
        moment(x)
        for x in alive(call, "resource").values()
        if all(p.get(k) in (None, x[k]) for k in ("ProfileId", "ResourceArn", "ResourceType"))
    ]
    return listed(call, all_, "ProfileResourceAssociations")


@instead(PROFILES, "DisassociateResourceFromProfile")
def disassociate_resource(call):
    p = asked(call)
    profile(call, p["ProfileId"])
    for x in alive(call, "resource").values():
        if (x["ProfileId"], x["ResourceArn"]) == (p["ProfileId"], p["ResourceArn"]) and not x.get("_deleted"):
            x["_deleted"] = now()
            words = f"Deleting the Profile to {x['_said']} association"
            return {"ProfileResourceAssociation": now_(x, "DELETING", words, None)}
    text = f"{p['ResourceArn']} is not associated with Profile {p['ProfileId']}."  # words not checked
    raise Refuse("ResourceNotFoundException", text)


# --- tags of all three ------------------------------------------------------------------------------------------------


def with_tags(call):
    wanted = asked(call)["ResourceArn"]
    if call.service == PROFILES:
        groups = [alive(call, "profile"), alive(call, "vpc")]
    else:
        groups = [things(call.service, k) for k in ("cluster", "panel", "rule", *KINDS)]
    for x in (x for g in groups for x in g.values()):
        if wanted in (x.get("Arn"), x.get("_arn")):
            return x
    raise Refuse("ResourceNotFoundException", f"The resource {wanted} does not exist.")  # words not checked


def tags_of(call):
    return {"Tags": dict(sorted(with_tags(call)["_tags"].items()))}


def tag(call):
    with_tags(call)["_tags"].update(asked(call)["Tags"])
    return {}


def untag(call):
    tags = with_tags(call)["_tags"]
    for k in asked(call)["TagKeys"]:
        tags.pop(k, None)
    return {}


for service in (PROFILES, CONTROL, READINESS):
    instead(service, "ListTagsForResources" if service == READINESS else "ListTagsForResource")(tags_of)
    instead(service, "TagResource")(tag)
    instead(service, "UntagResource")(untag)


# --- Recovery Controller: clusters, control panels, routing controls, safety rules ------------------------------------

REGIONS = ("ap-northeast-1", "ap-southeast-2", "eu-west-1", "us-east-1", "us-west-2")  # a cluster has a part in each
FIELD = {"cluster": "ClusterArn", "panel": "ControlPanelArn", "control": "RoutingControlArn", "rule": "SafetyRuleArn"}


def things(service, kind):
    """These two services have no regions: one shelf for all."""
    return tidy(SHELVES[service, "", kind], "_deleted", TAKES)


def bad(text):
    raise Refuse("ValidationException", text)


def conflict(text):
    raise Refuse("ConflictException", text)


def part(kind, arn_):
    x = things(CONTROL, kind).get(arn_)
    if x is None:
        raise Refuse("ResourceNotFoundException", f"{arn_} does not exist.")  # words not checked
    return x


def state(x):
    if x.get("_deleted"):
        return "PENDING_DELETION"
    return "DEPLOYED" if since(x["_changed"]) > TAKES else "PENDING"


def show(kind, x):
    out = {**shown(x), "Status": state(x), "Owner": ACCOUNT}
    if kind == "panel":
        out["RoutingControlCount"] = len(under("control", x))
    return out


def under(kind, x, field="ControlPanelArn"):
    """The things of this kind that belong to a panel or a cluster."""
    return [y for y in things(CONTROL, kind).values() if y[field] == x[field] and not y.get("_deleted")]


def add(kind, path, name, among, **fields):
    if any(x["Name"] == name for x in among):
        conflict(f"The name {name} already exists.")  # words not checked
    arn_ = f"arn:aws:route53-recovery-control::{ACCOUNT}:{path}"
    x = {**fields, "Name": name, FIELD[kind]: arn_, "_arn": arn_, "_changed": now(), "_tags": {}}
    things(CONTROL, kind)[arn_] = x
    return x


def gone(x):
    if x.get("_deleted"):
        conflict(f"{x['_arn']} is being deleted.")  # words not checked
    x["_deleted"] = now()
    return {}


@instead(CONTROL, "CreateCluster")
def create_cluster(call):
    p = asked(call)
    among = [x for x in things(CONTROL, "cluster").values() if not x.get("_deleted")]
    x = add("cluster", "cluster/" + uid(), p["ClusterName"], among, NetworkType=p.get("NetworkType") or "IPV4")
    x["ClusterEndpoints"] = [
        {"Endpoint": f"https://{secrets.token_hex(4)}.route53-recovery-cluster.{r}.amazonaws.com/v1", "Region": r}
        for r in REGIONS
    ]
    x["_tags"] = dict(p.get("Tags") or {})
    path = "controlpanel/" + secrets.token_hex(16)
    add("panel", path, "DefaultControlPanel", [], ClusterArn=x["ClusterArn"], DefaultControlPanel=True)
    return {"Cluster": show("cluster", x)}


@instead(CONTROL, "UpdateCluster")
def update_cluster(call):
    p = asked(call)
    x = part("cluster", p["ClusterArn"])
    x.update(NetworkType=p["NetworkType"], _changed=now())
    return {"Cluster": show("cluster", x)}


@instead(CONTROL, "DeleteCluster")
def delete_cluster(call):
    x = part("cluster", asked(call)["ClusterArn"])
    panels = under("panel", x, "ClusterArn")
    if any(not p["DefaultControlPanel"] or under("control", p) or under("rule", p) for p in panels):
        conflict(f"The cluster {x['ClusterArn']} still has control panels or routing controls.")  # words not checked
    for p in panels:
        gone(p)
    return gone(x)


@instead(CONTROL, "CreateControlPanel")
def create_panel(call):
    p = asked(call)
    cluster = part("cluster", p["ClusterArn"])
    among, path = under("panel", cluster, "ClusterArn"), "controlpanel/" + secrets.token_hex(16)
    x = add("panel", path, p["ControlPanelName"], among, ClusterArn=p["ClusterArn"], DefaultControlPanel=False)
    x["_tags"] = dict(p.get("Tags") or {})
    return {"ControlPanel": show("panel", x)}


@instead(CONTROL, "DeleteControlPanel")
def delete_panel(call):
    x = part("panel", asked(call)["ControlPanelArn"])
    if x["DefaultControlPanel"]:
        bad("The default control panel cannot be deleted.")  # words not checked
    if under("control", x) or under("rule", x):
        text = f"The control panel {x['Name']} still has routing controls or safety rules."  # words not checked
        conflict(text)
    return gone(x)


@instead(CONTROL, "CreateRoutingControl")
def create_control(call):
    p = asked(call)
    cluster = part("cluster", p["ClusterArn"])
    if p.get("ControlPanelArn"):
        panel = part("panel", p["ControlPanelArn"])
        if panel["ClusterArn"] != cluster["ClusterArn"]:
            bad("The control panel belongs to another cluster.")  # words not checked
    else:
        panel = next(x for x in under("panel", cluster, "ClusterArn") if x["DefaultControlPanel"])
    path = f"{panel['ControlPanelArn'].split(':')[-1]}/routingcontrol/{secrets.token_hex(8)}"
    own = panel["ControlPanelArn"]
    x = add("control", path, p["RoutingControlName"], under("control", panel), ControlPanelArn=own)
    return {"RoutingControl": show("control", x)}


CONTROLS = ("AssertedControls", "GatingControls", "TargetControls")


@instead(CONTROL, "DeleteRoutingControl")
def delete_control(call):
    x = part("control", asked(call)["RoutingControlArn"])
    if any(x["RoutingControlArn"] in (r.get(k) or []) for r in under("rule", x) for k in CONTROLS):
        conflict(f"The routing control {x['Name']} is still used by a safety rule.")  # words not checked
    return gone(x)


@instead(CONTROL, "UpdateControlPanel", "UpdateRoutingControl")
def rename(call):
    p, word = asked(call), call.operation.removeprefix("Update")
    kind, name = (
        ("panel", p.get("ControlPanelName")) if word == "ControlPanel" else ("control", p.get("RoutingControlName"))
    )
    x = part(kind, p[FIELD[kind]])
    field = "ClusterArn" if kind == "panel" else "ControlPanelArn"
    if any(y["Name"] == name for y in under(kind, x, field) if y is not x):
        conflict(f"The name {name} already exists.")  # words not checked
    x.update(Name=name, _changed=now())
    return {word: show(kind, x)}


def describe(kind, word):
    instead(CONTROL, "Describe" + word)(lambda call: {word: show(kind, part(kind, asked(call)[FIELD[kind]]))})


for kind, word in (("cluster", "Cluster"), ("panel", "ControlPanel"), ("control", "RoutingControl")):
    describe(kind, word)


@instead(CONTROL, "ListClusters")
def list_clusters(call):
    return listed(call, [show("cluster", x) for x in things(CONTROL, "cluster").values()], "Clusters")


@instead(CONTROL, "ListControlPanels")
def list_panels(call):
    wanted = asked(call).get("ClusterArn")
    if wanted:
        part("cluster", wanted)
    all_ = [show("panel", x) for x in things(CONTROL, "panel").values() if wanted in (None, x["ClusterArn"])]
    return listed(call, all_, "ControlPanels")


@instead(CONTROL, "ListRoutingControls")
def list_controls(call):
    x = part("panel", asked(call)["ControlPanelArn"])
    return listed(call, [show("control", c) for c in under("control", x)], "RoutingControls")


@instead(CONTROL, "ListAssociatedRoute53HealthChecks")
def associated_checks(call):
    x = part("control", asked(call)["RoutingControlArn"])
    checks = SHELVES["route53", "us-east-1", "check"].values()
    ids = [c["id"] for c in checks if c["config"].get("RoutingControlArn") == x["RoutingControlArn"]]
    return listed(call, ids, "HealthCheckIds")


def rule_answer(x):
    return {"AssertionRule" if "AssertedControls" in x else "GatingRule": show("rule", x)}


@instead(CONTROL, "CreateSafetyRule")
def create_rule(call):
    p = asked(call)
    both = [p[k] for k in ("AssertionRule", "GatingRule") if p.get(k)]
    if len(both) != 1:
        bad("Exactly one of AssertionRule and GatingRule must be set.")  # words not checked
    rule = deepcopy(both[0])
    panel = part("panel", rule["ControlPanelArn"])
    own = {c["RoutingControlArn"] for c in under("control", panel)}
    for a in (a for k in CONTROLS for a in rule.get(k) or []):
        if a not in own:
            bad(f"The routing control {a} is not in the control panel.")  # words not checked
    config, controls = rule["RuleConfig"], rule.get("AssertedControls") or rule.get("GatingControls") or []
    if not controls or config["Type"] == "ATLEAST" and not 1 <= config["Threshold"] <= len(controls):
        bad("The threshold must be between 1 and the number of controls.")  # words not checked
    path = f"{panel['ControlPanelArn'].split(':')[-1]}/safetyrule/{secrets.token_hex(8)}"
    x = add("rule", path, rule.pop("Name"), under("rule", panel), **rule)
    x["_tags"] = dict(p.get("Tags") or {})
    return rule_answer(x)


@instead(CONTROL, "DescribeSafetyRule")
def describe_rule(call):
    return rule_answer(part("rule", asked(call)["SafetyRuleArn"]))


@instead(CONTROL, "UpdateSafetyRule")
def update_rule(call):
    p = asked(call)
    new = p.get("AssertionRuleUpdate") or p.get("GatingRuleUpdate") or bad("There is nothing to change.")
    x = part("rule", new["SafetyRuleArn"])
    if ("AssertedControls" in x) != ("AssertionRuleUpdate" in p):
        bad("The safety rule is of the other kind.")  # words not checked
    x.update(Name=new["Name"], WaitPeriodMs=new["WaitPeriodMs"], _changed=now())
    return rule_answer(x)


@instead(CONTROL, "DeleteSafetyRule")
def delete_rule(call):
    return gone(part("rule", asked(call)["SafetyRuleArn"]))


@instead(CONTROL, "ListSafetyRules")
def list_rules(call):
    x = part("panel", asked(call)["ControlPanelArn"])
    names = {True: "ASSERTION", False: "GATING"}
    return listed(call, [{names["AssertedControls" in r]: show("rule", r)} for r in under("rule", x)], "SafetyRules")


@instead(CONTROL, "GetResourcePolicy")
def resource_policy(call):
    text = "There is no policy: the cluster is not shared with another account."  # words not checked
    raise Refuse("ResourceNotFoundException", text)


# --- Recovery Controller: is the other place ready? -------------------------------------------------------------------

KINDS = {  # kind: (its name in the API, its word in the ARN)
    "cell": ("Cell", "cell"),
    "recovery": ("RecoveryGroup", "recovery-group"),
    "check": ("ReadinessCheck", "readiness-check"),
    "set": ("ResourceSet", "resource-set"),
}
TYPES = """AWS::ApiGateway::Stage AWS::ApiGatewayV2::Stage AWS::AutoScaling::AutoScalingGroup AWS::CloudWatch::Alarm
AWS::EC2::CustomerGateway AWS::DynamoDB::Table AWS::EC2::Volume AWS::ElasticLoadBalancing::LoadBalancer
AWS::ElasticLoadBalancingV2::LoadBalancer AWS::Lambda::Function AWS::MSK::Cluster AWS::RDS::DBCluster
AWS::Route53::HealthCheck AWS::SQS::Queue AWS::SNS::Topic AWS::SNS::Subscription AWS::EC2::VPC AWS::EC2::VPNConnection
AWS::EC2::VPNGateway AWS::Route53RecoveryReadiness::DNSTargetResource""".split()


def ready_things(kind):
    return things(READINESS, kind)


def named(kind, name):
    x = ready_things(kind).get(name)
    if x is None:
        text = f"{KINDS[kind][0]} {name} does not exist."  # words not checked
        raise Refuse("ResourceNotFoundException", text)
    return x


def places():
    """ARN: the cells and recovery groups."""
    return {x["_arn"]: x for k in ("cell", "recovery") for x in ready_things(k).values()}


def known(arns, kinds=("cell", "recovery-group")):
    for a in arns:
        if a not in places() or a.split(":")[-1].split("/")[0] not in kinds:
            bad(f"{a} does not exist.")  # words not checked
    return list(arns)


def parents(x):
    return [a for a, y in places().items() if x["_arn"] in y["Cells"]]


def view(x):
    out = {**shown(x), "Tags": dict(x["_tags"])}
    return {**out, "ParentReadinessScopes": parents(x)[:1]} if "CellArn" in x else out


def content(kind, p, x=None):
    """The part of a request that can change later."""
    if kind == "cell" or kind == "recovery":
        cells = known(p.get("Cells") or [], ("cell",))
        if x and x["_arn"] in cells:
            bad("A cell cannot be inside itself.")  # words not checked
        return {"Cells": cells}
    if kind == "check":
        if p["ResourceSetName"] not in ready_things("set"):
            bad(f"ResourceSet {p['ResourceSetName']} does not exist.")  # words not checked
        return {"ResourceSet": p["ResourceSetName"]}
    if p["ResourceSetType"] not in TYPES:
        bad(f"{p['ResourceSetType']} is not a valid resource type.")  # words not checked
    if not p["Resources"]:
        bad("A resource set needs at least one resource.")  # words not checked
    return {"ResourceSetType": p["ResourceSetType"], "Resources": [target(r, p) for r in p["Resources"]]}


def full(data):
    """Without empty fields: programs send some."""
    if not isinstance(data, dict):
        return data
    return {k: y for k, y in ((k, full(v)) for k, v in data.items()) if y not in (None, "", {})}


def target(r, p):
    r = full(deepcopy(r))
    r["ReadinessScopes"] = known(r.get("ReadinessScopes") or [])
    dns = p["ResourceSetType"] == "AWS::Route53RecoveryReadiness::DNSTargetResource"
    if dns != ("DnsTargetResource" in r) or dns == ("ResourceArn" in r):
        bad("A resource is either an ARN or, for the type DNSTargetResource, a DNS target.")  # words not checked
    if dns:
        r.setdefault("ComponentId", secrets.token_hex(16))
    return r


def in_use(kind, x):
    if kind == "cell" and parents(x):
        return parents(x)[0]
    if kind == "set":
        return next(
            (c["_arn"] for c in ready_things("check").values() if c["ResourceSet"] == x["ResourceSetName"]), None
        )
    if kind in ("cell", "recovery"):
        sets = ready_things("set").values()
        scoped = (s["_arn"] for s in sets if any(x["_arn"] in r["ReadinessScopes"] for r in s["Resources"]))
        return next(scoped, None)
    return None


class Kind:
    """The five operations are the same for all four kinds."""

    def __init__(self, kind):
        self.kind, (self.word, self.path) = kind, KINDS[kind]
        self.name = self.word + "Name"
        for verb in ("Create", "Get", "Update", "Delete"):
            instead(READINESS, verb + self.word)(getattr(self, verb.lower()))
        instead(READINESS, f"List{self.word}s")(self.list)

    def create(self, call):
        p = asked(call)
        name = p[self.name]
        if name in ready_things(self.kind):
            conflict(f"{self.word} {name} already exists.")  # words not checked
        arn_ = f"arn:aws:route53-recovery-readiness::{ACCOUNT}:{self.path}/{name}"
        x = {self.name: name, self.word + "Arn": arn_, "_arn": arn_, **content(self.kind, p)}
        x["_tags"] = dict(p.get("Tags") or {})
        ready_things(self.kind)[name] = x
        return view(x)

    def get(self, call):
        return view(named(self.kind, asked(call)[self.name]))

    def update(self, call):
        p = asked(call)
        x = named(self.kind, p[self.name])
        x.update(content(self.kind, p, x))
        return view(x)

    def delete(self, call):
        x = named(self.kind, asked(call)[self.name])
        user = in_use(self.kind, x)
        if user:
            bad(f"{self.word} {x[self.name]} is still used by {user}.")  # words not checked
        del ready_things(self.kind)[x[self.name]]
        return {}

    def list(self, call):
        return listed(call, [view(x) for x in ready_things(self.kind).values()], self.word + "s")


for kind in KINDS:
    Kind(kind)


# The mock does not look at the resources. So it does not know if they are ready, and says so


@instead(READINESS, "GetReadinessCheckStatus")
def check_status(call):
    x = named("set", named("check", asked(call)["ReadinessCheckName"])["ResourceSet"])
    all_ = [
        {
            **{k: r[k] for k in ("ComponentId", "ResourceArn") if k in r},
            "Readiness": "UNKNOWN",
            "LastCheckedTimestamp": now(),
        }
        for r in x["Resources"]
    ]
    return {**listed(call, all_, "Resources"), "Readiness": "UNKNOWN", "Messages": []}


@instead(READINESS, "GetReadinessCheckResourceStatus")
def resource_status(call):
    p = asked(call)
    x = named("set", named("check", p["ReadinessCheckName"])["ResourceSet"])
    if not any(p["ResourceIdentifier"] in (r.get("ComponentId"), r.get("ResourceArn")) for r in x["Resources"]):
        text = f"{p['ResourceIdentifier']} is not in the readiness check."  # words not checked
        raise Refuse("ResourceNotFoundException", text)
    return {"Readiness": "UNKNOWN", "Rules": []}


@instead(READINESS, "GetCellReadinessSummary", "GetRecoveryGroupReadinessSummary")
def summary(call):
    """All readiness checks with a resource in this place, or in a cell inside it."""
    kind = "cell" if call.operation == "GetCellReadinessSummary" else "recovery"
    todo, inside = [named(kind, asked(call)[KINDS[kind][0] + "Name"])["_arn"]], set()
    while todo:
        a = todo.pop()
        if a not in inside:
            inside.add(a)
            todo += places().get(a, {}).get("Cells", [])
    checks = [
        {"ReadinessCheckName": c["ReadinessCheckName"], "Readiness": "UNKNOWN"}
        for c in ready_things("check").values()
        if any(inside & set(r["ReadinessScopes"]) for r in ready_things("set")[c["ResourceSet"]]["Resources"])
    ]
    return {**listed(call, checks, "ReadinessChecks"), "Readiness": "UNKNOWN"}


@instead(READINESS, "CreateCrossAccountAuthorization")
def authorize(call):
    wanted = asked(call)["CrossAccountAuthorization"]
    if wanted in ready_things("account"):
        conflict(f"The authorization {wanted} already exists.")  # words not checked
    ready_things("account")[wanted] = {}
    return {"CrossAccountAuthorization": wanted}


@instead(READINESS, "DeleteCrossAccountAuthorization")
def forbid(call):
    ready_things("account").pop(asked(call)["CrossAccountAuthorization"], None)
    return {}


@instead(READINESS, "ListCrossAccountAuthorizations")
def authorized(call):
    return listed(call, list(ready_things("account")), "CrossAccountAuthorizations")
